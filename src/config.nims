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

# Coding standard (CONTRIBUTING.md): the style check and these warnings are
# errors. Nim reports them for the modules of this package only, not for the
# compiler sources it links. The same list is in nim_analyzer.nimble for the
# tests.
switch("styleCheck", "error")
for w in ["Deprecated", "UnusedImport", "ProveInit", "UnsafeDefault",
          "UnsafeSetLen", "CaseTransition", "ObservableStores",
          "ResultShadowed", "BareExcept", "ImplicitTemplateRedefinition",
          "HoleEnumConv", "AnyEnumConv", "StdPrefix", "UnreachableCode",
          "UnreachableElse", "Uninit", "CStringConv", "EnumConv", "User"]:
  switch("warning", w & ":on")
  switch("warningAsError", w & ":on")
