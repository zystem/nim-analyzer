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

# Hardening of the release binary (docs/security.md). _FORTIFY_SOURCE needs
# optimisation, so only with -d:release. tools/check_hardening.py checks the
# result: PIE, full RELRO, bind now, no executable stack, stack protector.
# The release binary is a static PIE (musl, no interpreter): the same file runs
# in the image, from the archive and from the deb, rpm and AppImage on a glibc
# system.
when defined(release):
  switch("passC", "-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE")
  switch("passL", "-static-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack")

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
