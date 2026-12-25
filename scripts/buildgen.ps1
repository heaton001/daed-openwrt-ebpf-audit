$ErrorActionPreference = 'Stop'
$td = 'C:\Users\xj\.dsh\bot\workspace\.tmp\daed-audit-20261225'
$m = "$td\cache\modules\github.com\cilium\ebpf@v0.20.0"
$root = "$td\cache\hostgen"
$src = "$root\src\github.com\cilium\ebpf"
if (!(Test-Path -LiteralPath $src)) { New-Item -ItemType Directory -Path $src -Force | Out-Null }
Get-ChildItem -LiteralPath $m -Recurse -File -Filter '*.go' | ForEach-Object {
    $rel = $_.FullName.Substring($m.Length + 1)
    if ($rel -match '(^|\\)(cmd|examples?|testdata|test)(\\|$)' -or $_.Name -match '_test\.go$') { return }
    $destDir = Join-Path $src (Split-Path -Parent $rel)
    if (!(Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $src $rel) -Force
}
Copy-Item -LiteralPath "$m\go.mod" -Destination "$src\go.mod" -Force
Copy-Item -LiteralPath "$m\go.sum" -Destination "$src\go.sum" -Force
Copy-Item -LiteralPath "$m\cmd\bpf2go\main.go","$m\cmd\bpf2go\flags.go","$m\cmd\bpf2go\doc.go" -Destination "$root\cmd\bpf2go" -Force
Copy-Item -LiteralPath "$m\cmd\bpf2go\gen\compile.go","$m\cmd\bpf2go\gen\target.go","$m\cmd\bpf2go\gen\types.go","$m\cmd\bpf2go\gen\output.go","$m\cmd\bpf2go\gen\doc.go" -Destination "$root\cmd\bpf2go\gen" -Force
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:GOTOOLCHAIN='local'; $env:GOMODCACHE="$td\cache\modules"; $env:GOCACHE="$td\cache\build"; $env:GOPROXY='off'
Write-Output 'sources copied'
& 'C:\Program Files\Go\bin\go.exe' -C "$root\cmd\bpf2go" build -mod=readonly -o "$td\cache\tools\ebpfgen.exe" . 2>&1 | Select-Object -Last 8
Write-Output "native generator exit $LASTEXITCODE"
Get-Item -LiteralPath "$td\cache\tools\ebpfgen.exe" -ErrorAction SilentlyContinue | Select-Object Length
