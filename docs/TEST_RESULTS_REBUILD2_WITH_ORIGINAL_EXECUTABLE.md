# Rebuild2 Test Results — Original Executable Supplied

Command:

```bash
ASPHALT3_EXE=artifacts/original_package/sys/bin/asphalt3.exe \
PYTHONPATH=src:tools/stages:tools/recovered \
python -m unittest discover -s tests -v
```

Result from the local rebuild2 workspace:

- **17 tests run**
- **17 passed**
- **0 failed**
- **0 skipped**

Coverage includes core BAR parser tests, E32 header recognition, Python source syntax validation, and original-executable fingerprint checks for Stages 4D-3K, 4D-3L, 4D-3M, and 4D-3N.

This result is from the supplied local workspace with the original executable present. It is not the same as the public GitHub CI run, where proprietary game binaries are intentionally absent and binary-dependent tests are expected to skip.
