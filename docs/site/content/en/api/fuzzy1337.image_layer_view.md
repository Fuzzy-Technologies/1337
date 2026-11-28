# Internal retained image file attribution

`ViewRetainedImageFiles` reopens the caller-selected completion evidence in its
current workspace. It then verifies layer digests and resolves the selected
image-relative paths to visible file suppliers. The schema-one result preserves
the original archive, config, ordered layers and file member coordinates. Each
row refers to an input position and contains a verified supplier or a fixed
unknown reason. The view accepts a relocated workspace and reads retained
originals.

::: fuzzy1337.image_layer_view
