param([Parameter(Mandatory=$true)][string]$Path)
$ErrorActionPreference = "Stop"
$file = Get-Item -LiteralPath $Path
if ($file.PSIsContainer -or $file.Length -gt 16MB -or $file.FullName.Contains(',')) { throw "Choose an APK under 16 MiB with no comma in its path." }
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --cpus 0.5 --pids-limit 16 --mount "type=bind,source=$($file.FullName),target=/sample/input.apk,readonly" shield-static
exit $LASTEXITCODE
