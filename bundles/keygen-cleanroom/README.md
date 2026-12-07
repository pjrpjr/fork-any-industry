# Keygen API (Clean-Room Fork `keygen-api-a218a3f5`)

- **Spec ID**: `keygen-api-a218a3f5`
- **Version**: `1.0.0`
- **Format**: `openapi_3_1`
- **Automaton Digest**: `d1653d950a3a1220599a368561cda5091b9399e7a88f576959c64849857325cd`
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

Total operations: 111 | Entities: 15

- `GET /accounts/{account}/artifacts` (list, entity=`artifact`)
- `POST /accounts/{account}/artifacts` (create, entity=`artifact`)
- `DELETE /accounts/{account}/artifacts/{artifact}` (delete, entity=`artifact`)
- `GET /accounts/{account}/artifacts/{artifact}` (retrieve, entity=`artifact`)
- `PATCH /accounts/{account}/artifacts/{artifact}` (update, entity=`artifact`)
- `GET /accounts/{account}/components` (list, entity=`component`)
- `POST /accounts/{account}/components` (create, entity=`component`)
- `DELETE /accounts/{account}/components/{id}` (delete, entity=`component`)
- `GET /accounts/{account}/components/{id}` (retrieve, entity=`component`)
- `PATCH /accounts/{account}/components/{id}` (update, entity=`component`)
- `GET /accounts/{account}/entitlements` (list, entity=`entitlement`)
- `POST /accounts/{account}/entitlements` (create, entity=`entitlement`)
- `DELETE /accounts/{account}/entitlements/{entitlement}` (delete, entity=`entitlement`)
- `GET /accounts/{account}/entitlements/{entitlement}` (retrieve, entity=`entitlement`)
- `PATCH /accounts/{account}/entitlements/{entitlement}` (update, entity=`entitlement`)
- `GET /accounts/{account}/groups` (list, entity=`group`)
- `POST /accounts/{account}/groups` (create, entity=`group`)
- `DELETE /accounts/{account}/groups/{group}` (delete, entity=`group`)
- `GET /accounts/{account}/groups/{group}` (retrieve, entity=`group`)
- `PATCH /accounts/{account}/groups/{group}` (update, entity=`group`)
- `GET /accounts/{account}/licenses` (list, entity=`license`)
- `POST /accounts/{account}/licenses` (create, entity=`license`)
- `POST /accounts/{account}/licenses/actions/validate-key` (action, entity=`account`)
- `DELETE /accounts/{account}/licenses/{license}` (delete, entity=`license`)
- `GET /accounts/{account}/licenses/{license}` (retrieve, entity=`license`)
- `PATCH /accounts/{account}/licenses/{license}` (update, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/check-in` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/check-out` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/decrement-usage` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/increment-usage` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/reinstate` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/renew` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/reset-usage` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/revoke` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/suspend` (action, entity=`license`)
- `POST /accounts/{account}/licenses/{license}/actions/validate` (action, entity=`license`)
- `DELETE /accounts/{account}/licenses/{license}/entitlements` (delete, entity=`entitlement`)
- `GET /accounts/{account}/licenses/{license}/entitlements` (list, entity=`entitlement`)
- `POST /accounts/{account}/licenses/{license}/entitlements` (create, entity=`entitlement`)
- `PUT /accounts/{account}/licenses/{license}/group` (action, entity=`license`)
- ... and 71 more operations in `contract.json`
