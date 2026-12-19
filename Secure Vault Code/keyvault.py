import os
from functools import lru_cache
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient


@lru_cache(maxsize=1)
def _credential():
    # On App Service this uses the web app's system-assigned managed identity.
    # On your laptop it uses 'az login' / Visual Studio Code login.
    return DefaultAzureCredential()


@lru_cache(maxsize=1)
def _secret_client():
    url = os.environ.get("KEY_VAULT_URL")
    if not url:
        raise RuntimeError("App setting KEY_VAULT_URL is missing.")
    return SecretClient(vault_url=url, credential=_credential())


def get_secret(name: str) -> str:
    return _secret_client().get_secret(name).value
