# Task 3 Step 3 report

## Scope and implementation

Added the `--protection-service-install` SalesTests entry point, registered it in `Test-WindowsSource.ps1`, and compiled its fixture source only into the test executable under `PROTECTION_SERVICE_INSTALL_TESTS`. The fixture source has deterministic in-memory fake SCM and file-store boundaries and uses reflection to resolve the future production request and installer APIs, keeping the harness compilable while those APIs are absent. The production build source list was not changed because Step 4 production API sources do not exist yet.

## Verification

Built the client and test executable with the existing .NET Framework compiler using:

`powershell -NoProfile -ExecutionPolicy Bypass -File work/sales/build.ps1 -StandaloneTrial -PrivateRuntimePreview -Output "$env:TEMP\claude-service-preview.exe" -TestsOutput "$env:TEMP\claude-service-tests.exe"`

Build completed successfully. Ran:

`& "$env:TEMP\claude-service-tests.exe" --protection-service-install`

Expected assertion RED, since Step 4 production API is absent:

```text
System.InvalidOperationException: Production API missing: ProtectionServiceInstallRequest
   在 ProtectionServiceInstallTests.Run()
   在 SalesTests.Run(String[] args)
   在 SalesTests.Main(String[] args)
EXIT 1
```

No real service, elevation, WFP, proxy, firewall, DNS, or loopback settings were touched.

## Remaining Step 4 dependency

The full contract cases cannot exercise production behavior until `ProtectionServiceInstallRequest`, `ProtectionServicePackage`, `IProtectionServiceOperations`, and `ProtectionServiceInstaller` are added. The current focused mode proves the test executable builds and fails at the intended executable assertion.

## Contract fixture completion

The fixture now late-binds the exact Step 4 API contract. It creates runtime proxies for the two interfaces, records and mutates fake service/file state, and encodes parser rejection, invalid package/path/hash rejection, valid install settings and bytes, idempotence, conflicting registrations, restore hash refusal, and preservation of unrelated fixture data. The focused run still reaches the intended first missing API assertion. The build succeeded after fixing one compile-time cast in the proxy.


## Review fixes and recheck

Added typed exception assertions that unwrap reflection exceptions. Parser/package/path/hash validation expects InvalidDataException and service/image conflicts expect InvalidOperationException. Fake proxies now reject unknown interface methods. Added explicit mismatched installed-image and mismatched restore-identity cases with mutation counters and preserved state checks. Build succeeded. Focused executable RED remains at the first missing production type:

```text
System.InvalidOperationException: Production API missing: ProtectionServiceInstallRequest
   在 ProtectionServiceInstallTests.Run()
   在 SalesTests.Run(String[] args)
   在 SalesTests.Main(String[] args)
EXIT 1
```

## Operation-order review updates

Added cross-boundary operation order assertions for new install, idempotent install, and restore. Added exact-name/path/account registration with mismatched digest to the install conflict matrix, requiring unchanged registration and image state with no mutations. Restore installed-image mismatch now specifically requires InvalidOperationException. The fixture also checks manifest field values and read-only properties. Build succeeded. The focused executable remains red at the first missing API:

```text
System.InvalidOperationException: Production API missing: ProtectionServiceInstallRequest
   在 ProtectionServiceInstallTests.Run()
   在 SalesTests.Run(String[] args)
   在 SalesTests.Main(String[] args)
EXIT 1
```
