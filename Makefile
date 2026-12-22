# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Audit Sampler Contributors

.PHONY: verify test clean

verify:
	bash scripts/verify_all.sh

test:
	npm test
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s python -v
	(cd go && go vet ./... && go test -race -count=1 ./...)

clean:
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
	find . -name '*.pyc' -delete
	find . -name '*.class' -delete
	rm -f kairos-audit-sampler-*.tgz
