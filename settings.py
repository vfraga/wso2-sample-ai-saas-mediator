from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # WSO2 IS #1 (Enterprise IdP)
    ENT_BASE_URL: str = Field("https://localhost:9443", env="ENT_BASE_URL")
    ENT_ISSUER: str = Field("https://localhost:9443/oauth2/token", env="ENT_ISSUER")
    ENT_JWKS: str = Field("https://localhost:9443/oauth2/jwks", env="ENT_JWKS")
    ENT_AUTH_URL: str = Field("https://localhost:9443/oauth2/authorize", env="ENT_AUTH_URL")

    # Agent Configuration
    AGENT_ID: str = Field(..., env="AGENT_ID")
    AGENT_SECRET: str = Field(..., env="AGENT_SECRET")
    AGENT_CLIENT_ID: str = Field(..., env="AGENT_CLIENT_ID")
    AGENT_REDIRECT_URI: str = Field("http://localhost:6274/oauth/callback", env="AGENT_REDIRECT_URI")
    AGENT_PORT: int = 6274

    # MCP Server Configuration
    MCP_CLIENT_ID: str = Field(..., env="MCP_CLIENT_ID")
    MCP_CLIENT_SECRET: str = Field(..., env="MCP_CLIENT_SECRET")
    MCP_HOST: str = "localhost"
    MCP_PORT: int = 8000
    MCP_BASE_URL: str = f"http://{MCP_HOST}:{MCP_PORT}"

    REDIRECT_URI_WSO2: str = f"http://localhost:{MCP_PORT}/callback/wso2"
    REDIRECT_URI_SAAS: str = f"http://localhost:{MCP_PORT}/callback"

    # WSO2 IS #2 (SaaS Provider)
    SAAS_BASE_URL: str = Field("https://localhost:9444", env="SAAS_BASE_URL")
    SAAS_AUTH_URL: str = Field("https://localhost:9444/oauth2/authorize", env="SAAS_AUTH_URL")
    SAAS_TOKEN_URL: str = Field("https://localhost:9444/oauth2/token", env="SAAS_TOKEN_URL")
    SAAS_SCIM_URL: str = Field("https://localhost:9444/scim2/Users", env="SAAS_SCIM_URL")
    SAAS_CLIENT_ID: str = Field(..., env="SAAS_CLIENT_ID")
    SAAS_CLIENT_SECRET: str = Field(..., env="SAAS_CLIENT_SECRET")

    # Vault Configuration
    KEY_FILE: str = "vault.key"
    DB_FILE: str = "tokens.db"

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
