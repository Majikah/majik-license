# Error taxonomy

All public SDK errors extend `MajikLicenseError` and expose stable `code` and `category` values. Error context must contain bounded, non-secret metadata only. Expected invalidity is represented in `VerificationResult`; unexpected programming/runtime failures remain thrown errors.
