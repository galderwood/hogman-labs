# hogpool

Pool local LLM servers (Ollama, `llama-server`, vLLM, or any OpenAI-compatible HTTP backend) across multiple machines in your [Hogman](https://hogman.network) pen behind one local endpoint.

Point your editor, agent, or `curl` at `http://127.0.0.1:18080`, and `hogpool` routes each request to a machine in your pen that has the requested model loaded — streaming tokens back over Hogman with automatic failover and no open ports or API keys to manage.

Built with Python 3.11+ (standard library only) for Hogman 0.2.15+.

## Hogman Features Used

- **Stream listeners (`ALPN_STREAM`) with `http_identity = true`:** Exposes each GPU worker over a private `0600` Unix domain socket with explicit router `allow` lists in `hogman.toml`.
- **Local Developer API (`api.sock` / `developer_api.json`):** Discovers active GPU hosts dynamically via `GET /v1/pens/{pen}/members` and `GET /v1/pens/{pen}/shares`, and subscribes to `GET /v1/events?pen=<pen>` so workers are added or removed live on join/revocation.
- **Local peer dialer (`dial.sock`):** Opens multiplexed peer-to-peer HTTP streams directly to each GPU worker for health probing and SSE token streaming, constrained by `allowed_dial_services` and `allow_dial_relay` policy in `developer_api.json`.

## What It Does

1. **Discovers workers automatically:** Watches your Hogman pen for hosts exposing the configured service (for example `ollama`) and updates the pool live when machines join, leave, or are revoked.
2. **Tracks models and latency:** Periodically checks each worker's `/health` endpoint to learn which models are loaded and measures response time.
3. **Routes and fails over:** Sends incoming OpenAI/Ollama requests (including SSE token streams) to the least-busy healthy worker hosting that model, and falls back to the next worker if one disconnects or returns `502`/`503`.

## Quickstart

### 1. Expose a worker on each GPU machine

Start a local Unix-socket worker (using the included `mock_worker.py` to test, or a local proxy in front of Ollama / `llama-server`):

```sh
mkdir -m 0700 -p /tmp/hogpool-worker
python3 hogpool/mock_worker.py \
  --socket /tmp/hogpool-worker/worker.sock \
  --name gpu-a \
  --models llama3-8b,coder-32b
```

Expose that socket to your router machine by adding a listener to `hogman.toml` and running `hogman apply`:

```toml
version = 1

[pens.my-pen.listeners.ollama]
target = "/tmp/hogpool-worker/worker.sock"
http_identity = true
allow = ["@router/box"]
```

```sh
hogman apply hogman.toml
```

### 2. Enable Hogman's local developer API on the router machine

Create `~/.hogman/developer_api.json` (mode `0600`) and restart `hogman daemon`:

```json
{
  "enabled": true,
  "allowed_pens": ["my-pen"],
  "allowed_dial_services": ["ollama"],
  "allow_dial_relay": false
}
```

### 3. Start `hogpool` and send requests

```sh
python3 hogpool/router.py --pen my-pen --service ollama --listen 127.0.0.1:18080
```

Check which workers and models are online, then send a request:

```sh
curl http://127.0.0.1:18080/pool/status
curl -X POST http://127.0.0.1:18080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"coder-32b","stream":false}'
```

*(Pass `--static-peer <64-hex-peer-id>` if you want to pin workers explicitly without live discovery, or `--allow-relay` to permit relay fallback.)*

## Files

- `router.py` — Local HTTP gateway, worker discovery, health probing, and streaming proxy.
- `mock_worker.py` — Sample OpenAI/Ollama-compatible worker for local testing (`/health`, `/api/tags`, `/v1/chat/completions`, `/admin/drain`).
- `tests/test_hogpool.py` — Offline unit tests.

## Running Tests

```sh
PYTHONPATH=hogpool python3 -m unittest discover -s hogpool/tests -v
```
