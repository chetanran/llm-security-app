"""
Azure OpenAI client wrapper.

Supports two auth modes:
  - Managed Identity (production): set AZURE_USE_MANAGED_IDENTITY=true
  - API Key (local dev): set AZURE_OPENAI_API_KEY
"""
import os
from openai import AzureOpenAI


def _build_client() -> AzureOpenAI:
    endpoint = os.environ["AZURE_OPENAI_ENDPOINT"]
    api_version = os.environ.get("AZURE_OPENAI_API_VERSION", "2024-02-01")
    deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT", "gpt-4o")

    if os.environ.get("AZURE_USE_MANAGED_IDENTITY", "false").lower() == "true":
        from azure.identity import DefaultAzureCredential, get_bearer_token_provider
        token_provider = get_bearer_token_provider(
            DefaultAzureCredential(),
            "https://cognitiveservices.azure.com/.default",
        )
        return AzureOpenAI(
            azure_endpoint=endpoint,
            azure_ad_token_provider=token_provider,
            api_version=api_version,
        )

    return AzureOpenAI(
        azure_endpoint=endpoint,
        api_key=os.environ["AZURE_OPENAI_API_KEY"],
        api_version=api_version,
    )


_client: AzureOpenAI | None = None


def get_client() -> AzureOpenAI:
    global _client
    if _client is None:
        _client = _build_client()
    return _client


def get_deployment() -> str:
    return os.environ.get("AZURE_OPENAI_DEPLOYMENT", "gpt-4o")


def chat(
    messages: list[dict],
    max_tokens: int = 512,
    temperature: float = 0.0,
) -> str:
    response = get_client().chat.completions.create(
        model=get_deployment(),
        messages=messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    return response.choices[0].message.content or ""
