$ErrorActionPreference = 'Stop'
$ndk = "D:\AI_Tools\Android-Sdk\ndk\30.0.14904198"
$clang = Join-Path $ndk "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android24-clang++.cmd"
if (-not (Test-Path $clang)) {
  $clang = Join-Path $ndk "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android24-clang++.exe"
}
Write-Output "clang: $clang"
$out = "E:\lsposed\HMAHideSu\module\zygisk\arm64-v8a.so"
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
& $clang -shared -fPIC -O2 -fvisibility=hidden -static-libstdc++ `
  -o $out "E:\lsposed\HMAHideSu\jni\hidesu.cpp" -llog
if ($LASTEXITCODE -ne 0) { throw "compile failed: $LASTEXITCODE" }
Get-Item $out | Select-Object FullName, Length
