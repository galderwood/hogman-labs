# hogpool

A small user-space multi-host compute router built on top of Hogman's `api.sock`, `dial.sock`, and `hogman listen --http-identity` developer APIs.

It pools local OpenAI/Ollama-compatible HTTP servers across machines in a private Hogman pen — with zero open ports, zero TLS certificates to manage, zero API keys to rotate, and zero third-party Python dependencies.

## How It Works

1. **Worker discovery (`api.sock`):** Reads `GET /v1/pens/{pen}/shares` (`stream_services[]`) cross-checked against `GET /v1/pens/{pen}/members` (`is_host: true`) and subscribes to `GET /v1/events` (`Accept: application/x-ndjson`) so workers are added or evicted live as pen membership or host status changes. Accepts `--static-peer <64-hex>` for GMK-free sidecar hosts.
2. **Active health & model probes (`dial.sock`):** Opens short streams over `<api_dir>/dial.sock` to each active worker and calls `GET /health` to learn its loaded models and EWMA latency.
3. **Model-aware streaming proxy (`dial.sock` → `listen --http-identity`):** Routes incoming HTTP/1.1 requests (including `text/event-stream` token streams) to healthy workers advertising the requested `"model"`, ordered by `(in_flight, ewma_rtt_ms)`. Automatically fails over to the next healthy worker on dial errors or `502`/`503` drain responses.

## Files

- `router.py` — `HogpoolRouter` local HTTP gateway, `api.sock` discovery/event watcher, and coalescing-safe `dial.sock` client.
- `mock_worker.py` — Mock Ollama/OpenAI-compatible Unix-socket worker supporting `/health`, `/api/tags`, `/v1/chat/completions` (JSON + SSE streaming), and `/admin/drain` (`503`).
- `tests/test_hogpool.py` — Self-contained offline unit tests using mock `api.sock` and `dial.sock` endpoints.

## Running with Hogman (`>= 0.2.12`)

### 1. On each worker machine (`is_host = true`)

Expose a local Unix-socket backend (such as `mock_worker.py`, or a local bridge in front of Ollama / `llama-server`) using `hogman listen --http-identity`:

```sh
# Start the sample mock worker on a 0600 socket inside a 0700 directory:
python3 mock_worker.py --socket /tmp/hogpool-worker/worker.sock --name gpu-a --models llama3-8b,coder-32b

# Expose it to your router peer over your pen:
hogman listen --pen my-pen --http-identity --allow-peer @router/box ollama /tmp/hogpool-worker/worker.sock
```

### 2. On the router machine

Enable `api.sock` and `dial.sock` in `<state_dir>/developer_api.json` (mode `0600`) and restart `hogman daemon`:

```json
{
  "enabled": true,
  "allowed_pens": ["my-pen"],
  "allowed_dial_services": ["ollama"],
  "allow_dial_relay": false
}
```

Start `hogpool`:

```sh
python3 router.py --pen my-pen --service ollama --listen 127.0.0.1:18080
```

Inspect pool status or send requests:

```sh
curl http://127.0.0.1:18080/pool/status
curl -X POST http://127.0.0.1:18080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"coder-32b","stream":false}'
```

## Running Unit Tests

```sh
PYTHONPATH=hogpool python3 -m unittest discover -s hogpool/tests -v
```
