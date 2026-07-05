from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import jwt
from jwt import PyJWTError

app = FastAPI()

PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyF5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpObh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJ2VEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4L1gniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""

ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-ud12paiu.apps.exam.local"


@app.post("/verify")
async def verify(request: Request):
    try:
        body = await request.json()
        token = body.get("token")
    except Exception:
        return JSONResponse(status_code=401, content={"valid": False})

    if not token or not isinstance(token, str):
        return JSONResponse(status_code=401, content={"valid": False})

    try:
        claims = jwt.decode(
            token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={
                "require": ["exp", "iss", "aud"],
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
                "verify_signature": True,
            },
        )
    except PyJWTError:
        return JSONResponse(status_code=401, content={"valid": False})
    except Exception:
        return JSONResponse(status_code=401, content={"valid": False})

    return JSONResponse(
        status_code=200,
        content={
            "valid": True,
            "email": claims.get("email"),
            "sub": claims.get("sub"),
            "aud": claims.get("aud"),
        },
    )


@app.get("/")
async def root():
    return {"status": "ok", "service": "OAuth 2.0 / OIDC Token Verification Service"}
