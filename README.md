# Mock Update Registry

English | [Русский](README.ru.md)

An educational mock software update registry demonstrating secure updates based on pattern A.10 of GOST R 72118–2025.

The project simulates the complete workflow:

```text
publish → download → verify → install → rollback
```

The application is demonstrated through FastAPI Swagger UI. The registry stores published, signed packages. A device retrieves them through the Gateway, verifies them, and installs a local copy. An installation error triggers automatic rollback.

## Features

- Product creation, package publication, and version history.
- Manifest generation, SHA-256 hashing, and Ed25519 signatures.
- Signature verification using a public key trusted in advance.
- `target` compatibility checks and version comparison using `packaging.version.Version`.
- Separate server and device `current/fallback` pointers.
- Temporary storage with access rules for Downloader, Verifier, and Installer.
- Simulated installation and rollback using trusted local copies.
- Auditing of update stages and access denials.
- Four training fault scenarios.

## Technology stack

- Python 3.11 or newer.
- FastAPI and Pydantic.
- Local PostgreSQL, SQLAlchemy 2 with AsyncSession, and asyncpg.
- Alembic for database migrations.
- cryptography for Ed25519 and hashlib for SHA-256.
- python-dotenv for loading `.env`.
- pytest and httpx for tests.

## Environment setup

The commands below are for PowerShell. Run them from the project root: file and storage paths are relative to that directory.

### 1. Install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

### 2. Configure PostgreSQL

PostgreSQL must be running locally. Create the database through pgAdmin or psql if it does not exist:

```sql
CREATE DATABASE mock_update_registry;
```

Create `.env` from the example, preserving an existing configuration:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

The `.env` file uses just one variable:

```dotenv
DATABASE_URL=postgresql+asyncpg://USER:PASSWORD@localhost:5432/mock_update_registry
```

The following values are regular constants in `app/config.py`:

```python
STORAGE_ROOT = Path("storage")
SERVER_TRUSTED = True
```

### 3. Apply migrations

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

### 4. Provision a trusted public key

```powershell
.\.venv\Scripts\python.exe -m app.provision_key
```

This command explicitly adds the local training signer's public key to the trust store:

- Signer's private key: `storage/server/signing_key.raw`.
- Trusted public key: `storage/trusted_keys/<signing_key_id>.pub`.

If the signer's key does not exist, the command creates it. Provisioning the same public key again is allowed.

Use `--public-key` to provision a public key from a file that you already trust:

```powershell
.\.venv\Scripts\python.exe -m app.provision_key --public-key .\trusted-public-key.pub
```

The file must contain a raw Ed25519 public key (32 bytes). Verifier uses only trusted public keys. `signing_key_id` selects a key from this store; receiving a package does not add new trusted keys.

## Run the application

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

- Swagger UI: <http://127.0.0.1:8000/docs>.
- Health check: `GET /health`, returning `{"status":"ok"}`.

## Roles

The project has two roles, supplied through the `Role` HTTP header on routes that use the `get_role()` dependency:

- `Role: device` — an **update tester** who performs the ordinary package, device, and update operations.
- `Role: publisher` — a **package publisher** with all tester capabilities, plus product creation and package publication.

**A publisher can perform every operation in the implemented REST API, including package verification and installation, manual rollback, and training scenarios.**

### Publisher permissions

Only `publisher` may use:

- `POST /products` — create a product.
- `POST /products/{product_id}/packages` — publish an update package.

For these operations, enter `publisher` in the Swagger `Role` field. A request using the `device` role receives `403`, and the denial is recorded as `ACCESS_DENIED`.

On routes using `get_role()`, a missing header defaults to `device`. An unknown role returns `403` and records `ACCESS_DENIED`. The `Role` header is an educational authorization model; it does not authenticate the user's identity.

## Try the main workflow in Swagger

### 1. Create a product

Call `POST /products` with `Role: publisher`:

```json
{
  "name": "demo-app",
  "target": "linux-x64"
}
```

Keep the returned product `id`.

### 2. Publish the first version

Call `POST /products/{product_id}/packages`:

- `Role`: `publisher`.
- `version`: `1.0.0`.
- `file`: any nonempty training file.

The maximum file size is 16 MiB. The version must conform to PEP 440 and be strictly newer than the product's current server version.

### 3. Create a device

Call `POST /devices`, replacing `<product_id>` with the product UUID:

```json
{
  "name": "test-device",
  "product_id": "<product_id>",
  "target": "linux-x64"
}
```

Keep the device `id`. A new device has `null` values for both `current_package_id` and `fallback_package_id`.

### 4. Download and verify the package

Call `POST /devices/{device_id}/updates/download`. The response contains:

- `state`: `VERIFYING`.
- `temporary_storage.state`: `SEALED`.
- `id`: the newly created update session ID.

Then call `POST /updates/{session_id}/verify`. On success:

- `verification_result`: `PASSED`.
- `temporary_storage.state`: `VERIFIED`.
- The session remains in `VERIFYING`, waiting for installation.

### 5. Install the package

Call `POST /updates/{session_id}/install`. On success:

- The session reaches `COMPLETED`.
- The package is saved in `storage/devices/<device_id>/` and registered as trusted.
- The device's `current_package_id` points to the installed package.
- On the first installation, `fallback_package_id` remains `null`.
- Temporary `.pkg` and `.meta` files are deleted, and `cleaned_at` is set.

### 6. Update the device and perform rollback

Publish version `2.0.0`, then call `POST /devices/{device_id}/updates/run`. This route runs download → verify → install automatically.

After version `2.0.0` is installed successfully:

- Device `current` points to `2.0.0`.
- Device `fallback` points to `1.0.0`.

Use this new session's `id` for `POST /updates/{session_id}/rollback`. The device restores the session's original pointers: `current` becomes `1.0.0`, `fallback` becomes `null`, and the session reaches `ROLLED_BACK`.

Rollback uses trusted local copies and verifies their SHA-256 hashes. If an original copy is missing, corrupted, or untrusted, the session reaches `FAILED`, with the reason in `failure_code`.

### 7. Inspect device state and audit events

- `GET /devices/{device_id}` — current device state.
- `GET /updates/{session_id}` — session result, temporary storage, and scenario configuration.
- `GET /updates/{session_id}/events` — event sequence with component, level, message, and `details`.

A normal successful installation includes these events:

```text
UPDATE_CHECK_STARTED
UPDATE_FOUND
DOWNLOAD_STARTED
STORAGE_CREATED
DOWNLOAD_COMPLETED
STORAGE_SEALED
HASH_VALID
SIGNATURE_VALID
TARGET_VALID
VERSION_VALID
PACKAGE_VERIFIED
INSTALL_STARTED
DEVICE_CURRENT_UPDATED
INSTALL_COMPLETED
STORAGE_CLEANED
```

## Temporary storage and current/fallback

Temporary data follows this lifecycle:

```text
WRITE → SEALED → VERIFIED
              ↘ REJECTED
```

- Downloader writes data and seals storage only in `WRITE`.
- Verifier reads data only in `SEALED`.
- Installer reads data only in `VERIFIED`, after checking that the session permits installation.
- Denied access is recorded as `ACCESS_DENIED`.

Temporary files are cleaned up after installation, rollback, or rejection by Verifier. The database record retains the state history and `cleaned_at`; a new update creates its own storage in `WRITE`. A verified package waiting for installation remains available to Installer. File deletion errors are recorded as `STORAGE_CLEANUP_FAILED` and do not undo a successful installation.

Server and device pointers serve different purposes:

- `server_release_heads.current/fallback` — published versions recommended by the server.
- `device_state.current/fallback` — the device's installed and previous trusted local versions.

Publishing a new version changes the server pointers. Device pointers change after successful installation. Rollback restores the session's `original_current_package_id` and `original_fallback_package_id`. A failed installation does not add its target to the trusted packages; a trusted copy from an earlier successful installation is preserved.

## Training scenarios

Run a scenario through:

```text
POST /devices/{device_id}/scenarios/{scenario_type}/run
```

Swagger offers four values for `scenario_type`:

1. **`CORRUPTED_PACKAGE`** — one byte of the downloaded `.pkg` file is changed. Expected events: `HASH_INVALID → PACKAGE_REJECTED`.
2. **`INVALID_SIGNATURE`** — only the signature is corrupted; the file and manifest are preserved. Expected events: `HASH_VALID → SIGNATURE_INVALID → PACKAGE_REJECTED`.
3. **`OUTDATED_VERSION`** — a real, previously published, signed package with a version `<= current` on the device is downloaded. The manifest is unchanged. Expected events: `HASH_VALID → SIGNATURE_VALID → TARGET_VALID → VERSION_INVALID → PACKAGE_REJECTED`. If no older version exists, the current version is used to demonstrate rejection of an equal version.
4. **`INSTALLATION_FAILURE`** — download and verification succeed, then saving the package on the device raises an injected error. UpdateManager runs the ordinary rollback: `INSTALL_FAILED → ROLLBACK_STARTED → ROLLBACK_COMPLETED`. The final state is `ROLLED_BACK` if the original local copies are available and intact.

For `OUTDATED_VERSION` and `INSTALLATION_FAILURE`, the device must already have a successfully installed `current` package. `INSTALLATION_FAILURE` also requires a published version newer than `current`. If these conditions are not met, the route returns `409` with an explanation.

After the manual rollback described above, the device has `current = 1.0.0`, while the server has version `2.0.0`. All four scenarios can be run on this device.

Each run creates an ordinary session in `update_sessions`, storing `scenario_type` and `scenario_config`. `SCENARIO_STARTED` describes the scenario, the protection it demonstrates, and the injected fault. The shared Verifier, Installer, and UpdateManager then handle the update. `STORAGE_CLEANED` is added after cleanup.

## REST API

### Products and packages

- `POST /products` — create a product.
- `POST /products/{product_id}/packages` — publish a file with a version.
- `GET /products/{product_id}/packages` — published version history.
- `GET /products/{product_id}/latest` — current server package.
- `GET /packages/{package_id}/manifest` — manifest, signature, and `signing_key_id`.
- `GET /packages/{package_id}/content` — package contents.

### Devices and updates

- `POST /devices` — create a device.
- `GET /devices/{device_id}` — read device `current/fallback`.
- `POST /devices/{device_id}/updates/download` — download and seal a package.
- `POST /updates/{session_id}/verify` — verify a package.
- `POST /updates/{session_id}/install` — install a verified package.
- `POST /devices/{device_id}/updates/run` — run the complete normal update.
- `POST /updates/{session_id}/rollback` — restore the session's original pointers.
- `GET /updates/{session_id}` — session state and result.
- `GET /updates/{session_id}/events` — session audit events.
- `POST /devices/{device_id}/scenarios/{scenario_type}/run` — run a training scenario.
- `GET /health` — application health check.

Verification or installation results are provided in `state`, `verification_result`, and `failure_code`. For example, a simulated verification failure returns a session in `REJECTED` with the corresponding reason.

## Project structure

```text
app/
├── main.py                  # FastAPI and route registration
├── config.py                # DATABASE_URL and constants
├── provision_key.py         # explicit provisioning of a trusted public key
├── api/                     # REST API and Pydantic schemas
├── db/                      # SQLAlchemy models and AsyncSession
├── domain/                  # states, transitions, and access rules
├── services/                # registry, Gateway, Downloader, Verifier,
│                            # Installer, Rollback, UpdateManager, Monitor, scenarios
└── infrastructure/          # files, SHA-256, Ed25519, and trusted keys
alembic/                     # PostgreSQL migrations
storage/
├── server/                  # published packages and the training private key
├── temporary/               # temporary packages and metadata
├── devices/                 # trusted local device copies
└── trusted_keys/            # public keys trusted in advance
tests/                      # automated tests
```

## Database tables

- `products` — products and their `target` values.
- `packages` — versions, paths, SHA-256 hashes, exact manifest bytes, and signatures.
- `server_release_heads` — server `current/fallback` and the time the pointers were updated.
- `devices` — training devices.
- `device_trusted_packages` — successfully installed, trusted local copies.
- `device_state` — device `current/fallback`, referencing that device's trusted copies.
- `update_sessions` — states, original pointers, results, and scenario parameters.
- `temporary_storage` — temporary storage state and timestamps, including cleanup.
- `audit_events` — events and their `details`.

## Tests

Tests require access to the PostgreSQL database configured by `DATABASE_URL`, with migrations applied.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Tests create their own products and devices and delete their records after execution. For rollback tests, devices are prepared through normal successful installations. Coverage includes integrity, signatures, target compatibility, versions, access permissions, installation, restoration of both original pointers, scenarios, and temporary file cleanup.

## Simplifications relative to GOST R 72118–2025, pattern A.10

This is an educational mock update registry, so some requirements of pattern A.10 are implemented in a simplified form. Real TLS and certificate validation are replaced by a logical server trust check in `ExternalNetworkGateway`.

1. A virtual file system (VFS) and driver-level separation of data flows are not implemented; storage access is controlled by Python services.
2. Installing an update is simulated by saving a package in `storage/devices`, without updating an actual operating system or application.
3. Rollback is simulated by restoring `current/fallback` and using trusted local copies.
4. `Monitor` is implemented through `MonitorService` and `audit_events`.
5. `Role` is an educational authorization model.
6. The private Ed25519 key is stored locally, without a hardware security module (HSM).
