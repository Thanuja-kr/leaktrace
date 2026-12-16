# LeakTrace system architecture

The Windows shortcut starts the installed project Python interpreter without an interactive shell. A splash screen checks the FastAPI service on 127.0.0.1:8000. The existing service initializes SQLite and local key directories. A readiness query starts the permissioned validators before the browser app window opens. Development access uses the same server.

```mermaid
flowchart TD
 Desktop[Edge application window] --> API[Loopback FastAPI]
 API --> Store[SQLite and local file storage]
 API --> Crypto[Local encryption and recipient capsules]
 Crypto --> Receipt[Signed receipt and replicated receipt ledger]
 Receipt --> Gate[Permissioned commitment gate]
 Gate --> A[Validator A]
 Gate --> B[Validator B]
 Gate --> C[Validator C]
 Gate -->|Verified certificate and proof| Release[Key unwrap and marked PDF]
 Release --> Analysis[Individual and statistical analysis]
 Analysis --> Reports[Local evidence and research exports]
```

All validator processes bind to loopback, with independent signing keys, dynamically assigned ports, vote snapshots and histories. They share a host and administrative trust boundary. Research studies have separate database directories and chain IDs. Only bundled frontend assets are served by the static routes.
