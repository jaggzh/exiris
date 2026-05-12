vi:
	vi \
		Makefile \
		ei \
		ei-supervisor \
		test-sandbox.sh \

# ^ leave blank line

test:
	@echo
	@echo "For text-mode prompts (--tui): `make testt` or `make tt`"
	@echo

tt: testt

testt:
	./ei -p test-sandbox --tui ./test-sandbox.sh


tg: testg

testg:
	./ei -p test-sandbox --gui ./test-sandbox.sh

# ^ leave blank line
