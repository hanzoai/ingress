#######
# This Makefile contains all targets related to the documentation
#######

INGRESS_DOCS_BUILD_IMAGE ?= ingress-docs

SITE_DIR := $(CURDIR)/site

DOCKER_RUN_DOC_PORT := 8000
DOCKER_RUN_DOC_MOUNTS := -v $(CURDIR):/mkdocs
DOCKER_RUN_DOC_OPTS := --rm $(DOCKER_RUN_DOC_MOUNTS) -p $(DOCKER_RUN_DOC_PORT):8000

# Default: generates the documentation into $(SITE_DIR)
.PHONY: docs
docs: docs-clean docs-image docs-build

# Writer Mode: build and serve docs on http://localhost:8000 with livereload
.PHONY: docs-serve
docs-serve: docs-image
	docker run  $(DOCKER_RUN_DOC_OPTS) $(INGRESS_DOCS_BUILD_IMAGE) mkdocs serve -a 0.0.0.0:8000

## Pull image for doc building
.PHONY: docs-pull-images
docs-pull-images:
	grep --no-filename -E '^FROM' ./*.Dockerfile \
		| awk '{print $$2}' \
		| sort \
		| uniq \
		| xargs -P 6 -n 1 docker pull

# Utilities Targets for each step
.PHONY: docs-image
docs-image:
	docker build -t $(INGRESS_DOCS_BUILD_IMAGE) -f docs.Dockerfile ./

.PHONY: docs-build
docs-build: docs-image
	docker run $(DOCKER_RUN_DOC_OPTS) $(INGRESS_DOCS_BUILD_IMAGE) sh -c "mkdocs build \
		&& chown -R $(shell id -u):$(shell id -g) ./site"

.PHONY: docs-clean
docs-clean:
	rm -rf $(SITE_DIR)
