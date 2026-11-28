# Internal retained native image scan completion

`VerifyNativeImageScanCompletion` reads the exact evidence ID returned by
the original opted-in SDK scan. It resolves the six original VERSION/SCAN
acquisition records and verifies their job, scope, archive input and config
image in the saved workspace. The reader provides its original report and
acknowledged saved basis for offline projections. The owning workspace can
be relocated.

::: fuzzy1337.native_image_completion
