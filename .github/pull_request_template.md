## Summary
Describe what changed and why.

## Verification
- [ ] `python -m unittest discover -s tests -v`
- [ ] `python -m py_compile filedna.py api/index.py src/filedna/services/server.py src/filedna/core/http_common.py`
- [ ] `node --check src/filedna/web/js/app.js` (if frontend changed)
- [ ] Updated docs/tests where applicable
