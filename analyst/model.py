"""Talks to a model that runs on this computer, in Ollama."""
import json
import os
import urllib.error
import urllib.request
from functools import cache

ADDRESS = os.environ.get("OLLAMA_ADDRESS", "http://127.0.0.1:11434")
MODEL = os.environ.get("MODEL", "gemma4:e4b")
local = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # never through a proxy


def call(path, body):
    request = urllib.request.Request(ADDRESS + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with local.open(request, timeout=1800) as answer:
        return json.load(answer)


@cache
def can(model):
    return call("/api/show", {"model": model})["capabilities"]


def fields(answer):
    """The filled-in form, or nothing if the model stopped in the middle of it."""
    try:
        form = json.loads(answer["content"])
    except json.JSONDecodeError:
        return None
    return form if isinstance(form, dict) else None


def chat(messages, tools=None, form=None, model=MODEL, think=False):
    """One answer of the model. With a form (a JSON schema), the answer is JSON that fits it."""
    think = think or ("low" if model.startswith("gpt-oss") else False)          # gpt-oss always thinks, but it can think less
    body = {"model": model, "messages": messages, "stream": False, "keep_alive": "30m",
            "options": {"temperature": 0, "seed": 1, "num_ctx": 16384, "num_predict": 8000 if think else 1500}}
    if "thinking" in can(model):
        body["think"] = think
    if tools:
        body["tools"] = tools
    if form:
        body["format"] = form
    try:
        return call("/api/chat", body)["message"]
    except urllib.error.HTTPError as error:
        if error.code != 400 or not (tools and form):
            raise
        del body["tools"]           # some models can't fill in a form while they have tools
        return call("/api/chat", body)["message"]
