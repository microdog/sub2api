# Privacy Mask local stack

Runs a local Sub2API gateway with Postgres, Redis and a mock OpenAI-compatible
upstream, and loads the Privacy Mask plugin from an unsigned development
package. Intended only for development; `allow_unsigned` is enabled in this
stack.

## Start

```sh
export POSTGRES_PASSWORD=localdev
export ADMIN_EMAIL=admin@example.test
export ADMIN_PASSWORD=localdev-password
./deploy/privacy-mask-local/run.sh
```

`run.sh` builds `backend/build/privacy-mask-external-linux-amd64-dev.s2plugin`
and starts the compose stack. Open `http://localhost:8080` and log in with the
admin credentials above.

## Configure the plugin

1. **Admin → Plugins → Upload** and select
   `backend/build/privacy-mask-external-linux-amd64-dev.s2plugin`.
2. Open Privacy Mask, save a policy (for example enable **Credentials and
   secrets**), run **Test**, then enable the plugin.
3. Create a group and an OpenAI account whose base URL is
   `http://mock-upstream:9000/v1` and any API key. The mock upstream returns
   the last user message as the assistant reply.
4. Create an API key in the group and send a request:

```sh
curl -sS http://localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $SUB2API_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mock-model","messages":[{"role":"user","content":"contact casey@example.test and Authorization: Bearer sk-proj-abcdefghijklmnopqrstuvwxyz"}]}'
```

The response should restore the original text, while the mock upstream log
shows the masked request.

## Read logs

Plugin failures are written by the plugin to stderr and forwarded by the host
into the gateway log:

```sh
docker compose -f deploy/docker-compose.dev.yml -f deploy/docker-compose.privacy-mask.yml \
  logs -f sub2api | grep -E 'plugin_log|content_processing_failed'
```

Plugin log lines are JSON with `plugin_log` and fields such as `reason`,
`status`, `error_type` and `hits`; they never contain request text or mapping
values. Gateway rejections are logged as `content_processing_failed` with the
request path, status and error type. Mock upstream traffic (masked request
bodies) is visible with:

```sh
docker compose -f deploy/docker-compose.dev.yml -f deploy/docker-compose.privacy-mask.yml \
  logs -f mock-upstream
```

Set `PRIVACY_MASK_LOG_LEVEL=debug` on the `sub2api` service to include debug
events.

The mock upstream also accepts markers in the last user message for local
fault injection: `[[mock:plain]]` returns a 502 `text/html` response,
`[[mock:large-sse]]` returns one SSE event above the 1 MiB parse guard, which
the plugin forwards as it came and logs as `privacy_response_degraded`, and
`[[mock:slow]]` delays the response by two seconds for concurrency tests.
`POST /v1/responses` with `"stream": true` returns a Responses API SSE stream
with named events ending in `response.completed`; a client that closes the
connection right after that event leaves the gateway log at
`privacy_process_canceled`, not a failure.
