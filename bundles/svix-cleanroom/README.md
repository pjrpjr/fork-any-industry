# Svix API (Clean-Room Fork `svix-api-1258632a`)

- **Spec ID**: `svix-api-1258632a`
- **Version**: `1.960.0`
- **Format**: `openapi_3_1`
- **Automaton Digest**: `2197c9b50ed6730425a61f2177f682584729b433d21b5d0693dbcbe1b54f39bd`
- **Runtime Dependencies**: **Zero** (Python 3 standard library only)

## Quickstart

```bash
python3 server.py --host 127.0.0.1 --port 8080 --db ./cleanroom.db --api-key dev-cleanroom-key
```

## Standalone Verification (Isolated Stdlib Mode)

```bash
python3 -I -m unittest discover -s tests -v
```

## Bidirectional Data Migration

```bash
python3 migrator.py export --db ./cleanroom.db --format json --out ./backup.json
python3 migrator.py export --db ./cleanroom.db --format csv --out ./backup_csv/
python3 migrator.py import --db ./restored.db --format csv --in ./backup_csv/ --dry-run
```

## Compiled Operations

Total operations: 120 | Entities: 21

- `GET /api/v1/app` (list, entity=`app`)
- `POST /api/v1/app` (create, entity=`app`)
- `DELETE /api/v1/app/{app_id}` (delete, entity=`app`)
- `GET /api/v1/app/{app_id}` (retrieve, entity=`app`)
- `PATCH /api/v1/app/{app_id}` (update, entity=`app`)
- `PUT /api/v1/app/{app_id}` (update, entity=`app`)
- `GET /api/v1/app/{app_id}/attempt/endpoint/{endpoint_id}` (retrieve, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/attempt/msg/{msg_id}` (retrieve, entity=`msg`)
- `POST /api/v1/app/{app_id}/autoconfig` (create, entity=`autoconfig`)
- `DELETE /api/v1/app/{app_id}/autoconfig/{autoconfig_id}` (delete, entity=`autoconfig`)
- `GET /api/v1/app/{app_id}/destination` (list, entity=`destination`)
- `POST /api/v1/app/{app_id}/destination` (create, entity=`destination`)
- `DELETE /api/v1/app/{app_id}/destination/{destination_id}` (delete, entity=`destination`)
- `GET /api/v1/app/{app_id}/destination/{destination_id}` (retrieve, entity=`destination`)
- `PATCH /api/v1/app/{app_id}/destination/{destination_id}` (update, entity=`destination`)
- `PUT /api/v1/app/{app_id}/destination/{destination_id}` (update, entity=`destination`)
- `GET /api/v1/app/{app_id}/destination/{destination_id}/transformation` (retrieve, entity=`destination`)
- `GET /api/v1/app/{app_id}/endpoint` (list, entity=`endpoint`)
- `POST /api/v1/app/{app_id}/endpoint` (create, entity=`endpoint`)
- `DELETE /api/v1/app/{app_id}/endpoint/{endpoint_id}` (delete, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}` (retrieve, entity=`endpoint`)
- `PATCH /api/v1/app/{app_id}/endpoint/{endpoint_id}` (update, entity=`endpoint`)
- `PUT /api/v1/app/{app_id}/endpoint/{endpoint_id}` (update, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/attempt-stats` (retrieve, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/headers` (retrieve, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/msg` (list, entity=`endpoint`)
- `DELETE /api/v1/app/{app_id}/endpoint/{endpoint_id}/mtls` (delete, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/mtls` (retrieve, entity=`endpoint`)
- `DELETE /api/v1/app/{app_id}/endpoint/{endpoint_id}/oauth` (auth_token, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/oauth` (auth_token, entity=`endpoint`)
- `PUT /api/v1/app/{app_id}/endpoint/{endpoint_id}/oauth` (auth_token, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/secret` (retrieve, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/stats` (retrieve, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/endpoint/{endpoint_id}/transformation` (retrieve, entity=`endpoint`)
- `GET /api/v1/app/{app_id}/integration` (list, entity=`integration`)
- `POST /api/v1/app/{app_id}/integration` (create, entity=`integration`)
- `DELETE /api/v1/app/{app_id}/integration/{integ_id}` (delete, entity=`integration`)
- `GET /api/v1/app/{app_id}/integration/{integ_id}` (retrieve, entity=`integration`)
- `PUT /api/v1/app/{app_id}/integration/{integ_id}` (update, entity=`integration`)
- `POST /api/v1/app/{app_id}/mcp-events/subscribe` (action, entity=`app`)
- ... and 80 more operations in `contract.json`
