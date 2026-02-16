import base64
import hashlib
import json
import secrets
from urllib.parse import urlencode
from typing import Optional, Tuple

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from pydantic import AnyHttpUrl

import vault
from jwt_validator import JWTValidator
from settings import settings


class WSO2TokenVerifier(TokenVerifier):
    """Verifier for WSO2 Identity Server tokens."""

    def __init__(self) -> None:
        """Initializes the verifier with JWTValidator."""
        self.validator = JWTValidator(
            settings.ENT_JWKS,
            settings.ENT_ISSUER,
            settings.MCP_CLIENT_ID,
            ssl_verify=False
        )

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        """Verifies the provided access token.

        Args:
            token: The access token string.

        Returns:
            Optional[AccessToken]: The verified access token object or None if invalid.
        """
        try:
            payload = await self.validator.validate_token(token)
            return AccessToken(token=token, client_id=payload.get("azp"), scopes=[])
        except Exception:
            return None


mcp = FastMCP(
    "SaaS Mediator",
    token_verifier=WSO2TokenVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(settings.ENT_BASE_URL),
        resource_server_url=AnyHttpUrl(f"{settings.MCP_BASE_URL}/mcp"),
    )
)


@mcp.tool()
async def list_saas_users(agent_token: str) -> str:
    """Invokes SaaS SCIM API using bridged credentials.

    Args:
        agent_token: The OBO token from the enterprise identity provider.

    Returns:
        str: Serialized JSON string containing SCIM users or an error message.
    """
    validator = JWTValidator(
        settings.ENT_JWKS,
        settings.ENT_ISSUER,
        settings.MCP_CLIENT_ID,
        ssl_verify=False
    )
    try:
        payload = await validator.validate_token(agent_token)
        user_id = payload.get("sub")
    except Exception as e:
        return json.dumps({"error": f"Authentication failed: {str(e)}"})

    token_data = vault.get_saas_token(user_id)
    if not token_data:
        return json.dumps({
            "error": "Link required",
            "url": f"{settings.MCP_BASE_URL}/link"
        })

    async with httpx.AsyncClient(verify=False) as client:
        refresh_resp = await client.post(settings.SAAS_TOKEN_URL, data={
            "grant_type": "refresh_token",
            "refresh_token": token_data["refresh_token"],
            "client_id": settings.SAAS_CLIENT_ID,
            "client_secret": settings.SAAS_CLIENT_SECRET
        })

        if refresh_resp.status_code != 200:
            return json.dumps({"error": "SaaS Session Expired"})

        access_token = refresh_resp.json().get("access_token")
        # Update vault with new tokens
        vault.store_saas_token(user_id, refresh_resp.json())

        scim_resp = await client.get(
            settings.SAAS_SCIM_URL,
            headers={"Authorization": f"Bearer {access_token}"}
        )
        return json.dumps(scim_resp.json())


app = FastAPI()
app.mount("/mcp", mcp.sse_app())


def generate_pkce_pair() -> Tuple[str, str]:
    """Generates a PKCE code verifier and challenge.

    Returns:
        Tuple[str, str]: A tuple containing (verifier, challenge).
    """
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).decode().rstrip("=")
    return verifier, challenge


@app.get("/link")
async def start_linking() -> RedirectResponse:
    """Step 1: Discover Enterprise Identity.

    Returns:
        RedirectResponse: Redirect to Enterprise IdP authorization endpoint.
    """
    verifier, challenge = generate_pkce_pair()
    csrf_state = secrets.token_urlsafe(16)

    auth_params = {
        "response_type": "code",
        "client_id": settings.MCP_CLIENT_ID,
        "redirect_uri": settings.REDIRECT_URI_WSO2,
        "scope": "openid",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": csrf_state
    }

    query_string = urlencode(auth_params)
    auth_url = f"{settings.ENT_AUTH_URL}?{query_string}"

    resp = RedirectResponse(auth_url)
    resp.set_cookie(key="pkce_verifier", value=verifier, httponly=True)
    resp.set_cookie(key="csrf_state", value=csrf_state, httponly=True)
    return resp


@app.get("/callback/wso2")
async def wso2_callback(request: Request, code: str, state: str) -> RedirectResponse:
    """Step 2: Bridge Enterprise Identity to SaaS.

    Args:
        request: The incoming FastAPI request.
        code: The authorization code from Enterprise IdP.
        state: The CSRF state token.

    Returns:
        RedirectResponse: Redirect to SaaS Provider authorization endpoint.

    Raises:
        HTTPException: If CSRF state mismatch occurs.
    """
    if state != request.cookies.get("csrf_state"):
        raise HTTPException(status_code=403, detail="CSRF mismatch")

    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.post(settings.ENT_ISSUER, data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.REDIRECT_URI_WSO2,
            "client_id": settings.MCP_CLIENT_ID,
            "client_secret": settings.MCP_CLIENT_SECRET,
            "code_verifier": request.cookies.get("pkce_verifier")
        })
        resp.raise_for_status()

        payload = jwt.decode(
            resp.json().get("id_token"),
            options={"verify_signature": False}
        )
        user_uuid = payload.get("sub")

        saas_auth_params = {
            "response_type": "code",
            "client_id": settings.SAAS_CLIENT_ID,
            "scope": "openid internal_user_mgt_list",
            "redirect_uri": settings.REDIRECT_URI_SAAS,
            "state": user_uuid
        }
        query_string = urlencode(saas_auth_params)
        resp = RedirectResponse(f"{settings.SAAS_AUTH_URL}?{query_string}")
        resp.set_cookie(key="linking_user", value=user_uuid, httponly=True)
        return resp


@app.get("/callback")
async def saas_callback(request: Request, code: str, state: str) -> HTMLResponse:
    """Step 3: Finalize Chaining.

    Args:
        request: The FastAPI request.
        code: The authorization code from SaaS Provider.
        state: The user UUID from Enterprise IdP.

    Returns:
        HTMLResponse: Success message.
    """
    if state != request.cookies.get("linking_user"):
        raise HTTPException(status_code=403, detail="Linking session mismatch")

    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.post(settings.SAAS_TOKEN_URL, data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.REDIRECT_URI_SAAS,
            "client_id": settings.SAAS_CLIENT_ID,
            "client_secret": settings.SAAS_CLIENT_SECRET
        })
        resp.raise_for_status()
        vault.store_saas_token(state, resp.json())
        return HTMLResponse("<h1>Linked Successfully!</h1>")
