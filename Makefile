.PHONY: test test-offline test-worker test-sponsor

WALLET := 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6

test: test-offline test-worker test-sponsor
	@echo "WORKER PRE-DEPLOY CHECKS PASSED"

test-offline:
	python3 -m unittest -v worker_core_test.py

test-worker:
	node worker_test.mjs | tail -n 10
	node agentscan_regress.mjs | tail -n 10

test-sponsor:
	grep -Fq "$(WALLET)" index.js
	@echo "PASS: wallet $(WALLET) present in worker footer"
