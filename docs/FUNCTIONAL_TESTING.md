# Functional acceptance

Run the [guided assessment](GUIDED_ASSESSMENT.md) with the installed wheel and a new output directory. Keep the report, scan summary and original input digests. Verify a copied workspace with `workspace open`, export again and compare the original and reopened JSON bytes. Check that the summary preserves the reason an input could not be assessed.

CI also builds a wheel from the source distribution and exercises an installed copy in an isolated container. Its off-line synthetic lifecycle checks use locally saved inputs. The release workflow repeats the installation check against the published wheel and records the distribution digests in the release evidence.
