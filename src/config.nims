# The analyzer links the Nim compiler as a library: the same version as the
# compiler that builds it (the sources ship with the toolchain).
switch("path", "$nim")
switch("define", "drnim")          # enables graph.strongSemCheck in sempass2
switch("define", "booting")
switch("define", "nimcore")
switch("define", "nimPreviewSlimSystem")
switch("define", "nimPreviewCstringConversion")
switch("define", "nimPreviewProcConversion")
switch("define", "nimPreviewRangeDefault")
switch("define", "nimPreviewNonVarDestructor")
switch("define", "nimPreviewCheckedClose")
switch("define", "nimPreviewAsmSemSymbol")
switch("define", "nimPreviewCStringComparisons")
switch("threads", "on")
switch("hint", "XDeclaredButNotUsed:off")
