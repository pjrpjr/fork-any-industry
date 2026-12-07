# OpenStatus API (Clean-Room Fork `openstatus-api-286ad364`)

- **Spec ID**: `openstatus-api-286ad364`
- **Version**: `1.0.0`
- **Format**: `openapi_3_0`
- **Automaton Digest**: `6585ef61ee2e3c2dec7df39317628defa43af818c98234de8292f24023ccfd23`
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

Total operations: 39 | Entities: 11

- `POST /check/http` (create, entity=`check`)
- `GET /incident` (list, entity=`incident`)
- `GET /incident/{id}` (retrieve, entity=`incident`)
- `PUT /incident/{id}` (update, entity=`incident`)
- `GET /maintenance` (list, entity=`maintenance`)
- `POST /maintenance` (create, entity=`maintenance`)
- `GET /maintenance/{id}` (retrieve, entity=`maintenance`)
- `PUT /maintenance/{id}` (update, entity=`maintenance`)
- `GET /monitor` (list, entity=`monitor`)
- `POST /monitor` (create, entity=`monitor`)
- `POST /monitor/dns` (create, entity=`monitor`)
- `PUT /monitor/dns/{id}` (update, entity=`monitor`)
- `POST /monitor/http` (create, entity=`monitor`)
- `PUT /monitor/http/{id}` (update, entity=`monitor`)
- `POST /monitor/tcp` (create, entity=`monitor`)
- `PUT /monitor/tcp/{id}` (update, entity=`monitor`)
- `DELETE /monitor/{id}` (delete, entity=`monitor`)
- `GET /monitor/{id}` (retrieve, entity=`monitor`)
- `PUT /monitor/{id}` (update, entity=`monitor`)
- `GET /monitor/{id}/result/{resultId}` (retrieve, entity=`result`)
- `POST /monitor/{id}/run` (action, entity=`monitor`)
- `GET /monitor/{id}/summary` (list, entity=`monitor`)
- `POST /monitor/{id}/trigger` (action, entity=`monitor`)
- `GET /notification` (list, entity=`notification`)
- `POST /notification` (create, entity=`notification`)
- `GET /notification/{id}` (retrieve, entity=`notification`)
- `GET /page` (list, entity=`page`)
- `POST /page` (create, entity=`page`)
- `GET /page/{id}` (retrieve, entity=`page`)
- `PUT /page/{id}` (update, entity=`page`)
- `POST /page_subscriber/{id}/update` (action, entity=`page_subscriber`)
- `GET /status_report` (list, entity=`status_report`)
- `POST /status_report` (create, entity=`status_report`)
- `DELETE /status_report/{id}` (delete, entity=`status_report`)
- `GET /status_report/{id}` (retrieve, entity=`status_report`)
- `POST /status_report/{id}/update` (action, entity=`status_report`)
- `POST /status_report_update` (create, entity=`status_report_update`)
- `GET /status_report_update/{id}` (retrieve, entity=`status_report_update`)
- `GET /whoami` (retrieve, entity=`whoami`)
