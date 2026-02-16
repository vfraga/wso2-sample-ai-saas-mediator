import asyncio
import json
import logging

import httpx
import jwt
from asgardeo import AsgardeoConfig
from asgardeo.models import OAuthToken
from asgardeo_ai import AgentAuthManager, AgentConfig
from mcp import ClientSession
from mcp.client.sse import sse_client

from oauth_callback import OAuthCallbackServer
from settings import settings

# Localhost SSL Workaround: Patch httpx at runtime for self-signed certs.
_orig_init = httpx.AsyncClient.__init__
httpx.AsyncClient.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, "verify": False})

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)


async def get_obo_token_manual(
        auth_code: str,
        verifier: str,
        agent_token: OAuthToken
) -> OAuthToken:
    """Production-grade manual token exchange ensuring actor_token delivery.

    Args:
        auth_code: The authorization code received from the callback.
        verifier: The PKCE code verifier.
        agent_token: The agent's own access token to be used as actor_token.

    Returns:
        OAuthToken: The OBO token for the delegated user.
    """
    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.post(settings.ENT_ISSUER, data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": settings.AGENT_REDIRECT_URI,
            "client_id": settings.AGENT_CLIENT_ID,
            "client_secret": settings.AGENT_SECRET,
            "code_verifier": verifier,
            "actor_token": agent_token.access_token,
            "actor_token_type": "urn:ietf:params:oauth:token-type:jwt"
        })
        resp.raise_for_status()
        data = resp.json()
        return OAuthToken(
            access_token=data["access_token"],
            id_token=data.get("id_token")
        )


async def main() -> None:
    """Narrative: Authenticate Agent -> Delegate User (OBO) -> Invoke Mediator Tool."""

    # 1. Initialize Agent and Enterprise IdP Configurations
    config = AsgardeoConfig(
        base_url=settings.ENT_BASE_URL,
        client_id=settings.AGENT_CLIENT_ID,
        redirect_uri=settings.AGENT_REDIRECT_URI
    )
    agent_cfg = AgentConfig(
        agent_id=settings.AGENT_ID,
        agent_secret=settings.AGENT_SECRET
    )

    async with AgentAuthManager(config, agent_cfg) as auth:
        # 2. Authenticate Agent
        logger.info("Authenticating Agent...")
        agent_tok = await auth.get_agent_token(["openid"])

        # 3. Delegate User (OBO Flow)
        url, _, verif = auth.get_authorization_url_with_pkce(["openid"])
        print(f"\nAuthorize Agent to act on your behalf: {url}")

        cb = OAuthCallbackServer(port=settings.AGENT_PORT)
        cb.start()
        code, _, _ = await cb.wait_for_code()
        cb.stop()

        logger.info("Exchanging OBO Token...")
        obo = await get_obo_token_manual(code, verif, agent_tok)
        user = jwt.decode(obo.id_token, options={"verify_signature": False}).get('sub')
        logger.info(f"Acting for User: {user}")

    # 4. Invoke Mediator Tool via MCP
    mcp_url = f"{settings.MCP_BASE_URL}/mcp/sse"
    async with sse_client(
            mcp_url,
            headers={"Authorization": f"Bearer {obo.access_token}"}
    ) as streams:
        async with ClientSession(streams[0], streams[1]) as sess:
            await sess.initialize()

            logger.info("Invoking list_saas_users tool...")
            res = await sess.call_tool(
                "list_saas_users",
                arguments={"agent_token": obo.access_token}
            )

            print("\n--- SAAS RESPONSE ---")
            print(json.dumps(json.loads(res.content[0].text), indent=2))


if __name__ == "__main__":
    asyncio.run(main())
