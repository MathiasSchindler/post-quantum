.PHONY: milestone1 milestone2 milestone3 milestone4 milestone5 milestone6 milestone7 browser-probe browser-cnsa-preset chromium-patch-check browser-lab browser-lab-check browser-hybrid-check browser-hybrid-lab https https-tools macos-smoke macos-runtime macos-crypto macos-tls crypto-vectors reference-tls hardening-check fuzz fuzz-run fuzz-merge sanitizer sanitizer-interop
# Both native targets bootstrap into the same linker cache.
.NOTPARALLEL:

milestone1: macos-smoke reference-tls

milestone2: macos-runtime

milestone3: macos-crypto crypto-vectors

milestone4: macos-tls
	bash scripts/reference-tls.sh --native "$(CURDIR)/.build/macos-arm64/tls" "$(CURDIR)/.build/macos-arm64/tls-lto"

milestone5: https
	bash scripts/reference-tls.sh --https "$(CURDIR)/.build/macos-arm64/https" "$(CURDIR)/.build/macos-arm64/https-lto"

milestone6: https
	bash scripts/reference-tls.sh --quic "$(CURDIR)/.build/macos-arm64/https" "$(CURDIR)/.build/macos-arm64/https-lto"

milestone7: milestone6 browser-probe

browser-probe:
	node --test tests/clienthello.test.mjs
	node scripts/browser-probe.mjs

browser-cnsa-preset:
	node scripts/browser-probe.mjs --cnsa-preset

chromium-patch-check:
	bash scripts/check-chromium-cnsa-patch.sh

browser-lab: https
	bash scripts/reference-tls.sh --browser-lab "$(CURDIR)/.build/macos-arm64/https"

browser-lab-check: https
	bash scripts/reference-tls.sh --browser-lab-check "$(CURDIR)/.build/macos-arm64/https"

browser-hybrid-check: https
	bash scripts/reference-tls.sh --browser-hybrid "$(CURDIR)/.build/macos-arm64/https" "$(CURDIR)/.build/macos-arm64/https-lto"

browser-hybrid-lab: https
	bash scripts/reference-tls.sh --browser-hybrid-lab "$(CURDIR)/.build/macos-arm64/https"

https:
	bash scripts/macos-smoke.sh https

https-tools:
	bash scripts/build-tls-peer.sh "$(CURDIR)/.build/tls-peer"

macos-smoke:
	bash scripts/macos-smoke.sh

macos-runtime:
	bash scripts/macos-smoke.sh runtime

macos-crypto:
	bash scripts/macos-smoke.sh crypto

macos-tls:
	bash scripts/macos-smoke.sh tls

crypto-vectors:
	bash scripts/crypto-vectors.sh

reference-tls:
	bash scripts/reference-tls.sh

hardening-check:
	bash scripts/macos-smoke.sh stack
	bash scripts/macos-smoke.sh https-errors

sanitizer:
	bash scripts/macos-smoke.sh sanitizer
	bash scripts/macos-smoke.sh runtime-asan
	bash scripts/macos-smoke.sh https-asan
	bash scripts/macos-smoke.sh fuzz-asan
	printf 'mode run\nseed 1\nseconds 5\nexecs 1000\ntimeout 2\ninputs\n' | \
		timeout -k 2 20 .build/macos-arm64/fuzz-asan

sanitizer-interop: sanitizer
	bash scripts/reference-tls.sh --https "$(CURDIR)/.build/macos-arm64/https-asan" "$(CURDIR)/.build/macos-arm64/https-asan-lto"
	bash scripts/reference-tls.sh --quic "$(CURDIR)/.build/macos-arm64/https-asan" "$(CURDIR)/.build/macos-arm64/https-asan-lto"

fuzz:
	bash scripts/macos-smoke.sh fuzz
	bash scripts/fuzz.sh check

fuzz-run:
	bash scripts/macos-smoke.sh fuzz
	bash scripts/fuzz.sh run $(or $(TARGET),all)

fuzz-merge:
	bash scripts/fuzz.sh merge $(or $(TARGET),all)
