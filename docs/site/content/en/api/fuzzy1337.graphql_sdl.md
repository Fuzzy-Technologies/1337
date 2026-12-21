# fuzzy1337.graphql_sdl

Review one acknowledged GraphQL SDL acquisition. The inventory includes root
operation names, declared types, arguments and exact source coordinates. It
omits original literal values. The `graphql-sdl` extra enables the optional
parser used by `1337 api review-graphql-sdl`.

An explicit `--compare-evidence` compares the root declarations of two
acknowledged originals in the same workspace. The result reports added,
removed and changed root fields and retains both original acquisitions.
Comparison uses the root type, return type and argument shape, including
default presence. Declaration order, coordinates and literal values are
outside the comparison.

::: fuzzy1337.graphql_sdl
