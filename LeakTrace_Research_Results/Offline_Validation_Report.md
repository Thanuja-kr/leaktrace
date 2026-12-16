# LeakTrace offline validation

**Scope.** Process-level simulation with loopback retained. No Wi-Fi adapter, firewall, network policy or OS service was changed. Physical disconnection was not tested.

The opt-in guard in lab/offline/sitecustomize.py rejected non-loopback Python socket connection, datagram and name-resolution requests. Child validator processes inherited the guard. Playwright intercepted application requests in Edge and rejected non-local destinations. No external attempts were recorded by these checks. Native library traffic, Edge background tasks and OS synchronization are outside this instrumented scope.

- Regression suite under the guard: 43 passed, 0 failed in 456.55 seconds. One Starlette test client deprecation warning.
- Browser: both fourteen-step modes reached the summary. Back and forward review, blockchain inspection, candidate ranking, evaluation, PDF/CSV/JSON downloads and local Inter font loading passed. No browser errors or failed HTTP responses were recorded.
- Desktop: the prior local window closed, port 8000 was released and a guarded restart opened Dashboard. Three validators answered on loopback. A saved five-block study verified after restart.
- The synthetic individual investigation returned MATCHED_COPY with valid signature, Merkle proof and ledger quorum. The unmarked control returned INSUFFICIENT_FINGERPRINT_DATA.

## Reproduce in a fresh PowerShell session

Install Playwright and Edge before the isolated run. Use Windows CPython with the project dependencies. From the repository root run the following. The environment settings last only for this shell and children.

~~~powershell
$env:PYTHONPATH = "$PWD\lab\offline"
$env:LEAKTRACE_TEST_GUARD = "$PWD\results\offline.audit"
.\.venv312\Scripts\python.exe -m pytest -q tests
.\.venv312\Scripts\python.exe lab\offline_validate.py
~~~

Review the audit log for guard activation and any BLOCKED entries. This simulation does not establish that the computer is air-gapped.
