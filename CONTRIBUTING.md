# Contributing to Zeek FlowMeter

Thank you for helping. Bug reports and pull requests are welcome.

## Reporting a problem

Open an issue with the Zeek version, the command you ran, and what you expected. If you can, attach a small capture that shows the problem, made from documentation addresses (192.0.2.0/24, 2001:db8::/32) rather than real traffic.

## Changing the code

1. Fork the repository and create a branch for your change. `master` only changes through pull requests.
2. Add a test for every fix or feature, in `testing/tests`. Tests use [btest](https://github.com/zeek/btest), which comes with Zeek. Run them with:

       cd testing && btest

   They must pass with Zeek 8.0 (8.0.5 or later) and 9.0. After a deliberate change of output, update the baselines with `btest -U` and check the diff.
3. Test traces are synthetic: add a function to `testing/Traces/generate.py` (it needs [scapy](https://scapy.net)) that builds the trace and says what it contains and which values the test expects. Do not add captures of real traffic.
4. If a change alters values in `flowmeter.log`, list it in `CHANGES.md` with the columns it affects: people compare features computed with different versions.
5. Keep one topic per commit, with a message that says what changed and why.
6. Open a pull request into `master` that describes the change and how you tested it.

Contributions are released under the project's [MIT License](LICENSE).
