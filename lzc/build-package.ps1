$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$DistDir = Join-Path $RootDir "lzc-dist"
$Node = (Get-Command node -ErrorAction Stop).Source
$NpmCli = Join-Path $RootDir "tools/npm/bin/npm-cli.js"

Set-Location $RootDir

$env:PRISMA_CLI_BINARY_TARGETS = "linux-musl,linux-musl-openssl-3.0.x"
$env:npm_config_platform = "linux"
$env:npm_config_arch = "x64"
$env:npm_config_libc = "musl"

if (Test-Path -LiteralPath $DistDir) {
    Remove-Item -LiteralPath $DistDir -Recurse -Force
}
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

Push-Location (Join-Path $RootDir "server")
& $Node $NpmCli ci
if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
& $Node $NpmCli exec prisma generate
if ($LASTEXITCODE -ne 0) { throw "prisma generate failed" }
Pop-Location

Copy-Item -LiteralPath (Join-Path $RootDir "index.html") -Destination $DistDir -Force
Copy-Item -LiteralPath (Join-Path $RootDir "login.html") -Destination $DistDir -Force
Copy-Item -LiteralPath (Join-Path $RootDir "admin") -Destination (Join-Path $DistDir "admin") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "app") -Destination (Join-Path $DistDir "app") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "css") -Destination (Join-Path $DistDir "css") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "js") -Destination (Join-Path $DistDir "js") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "public") -Destination (Join-Path $DistDir "public") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "views") -Destination (Join-Path $DistDir "views") -Recurse -Force

New-Item -ItemType Directory -Path (Join-Path $DistDir "server") -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $RootDir "server/package.json") -Destination (Join-Path $DistDir "server/package.json") -Force
Copy-Item -LiteralPath (Join-Path $RootDir "server/package-lock.json") -Destination (Join-Path $DistDir "server/package-lock.json") -Force
Copy-Item -LiteralPath (Join-Path $RootDir "server/prisma") -Destination (Join-Path $DistDir "server/prisma") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "server/src") -Destination (Join-Path $DistDir "server/src") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $RootDir "server/node_modules") -Destination (Join-Path $DistDir "server/node_modules") -Recurse -Force

$DistLzcDir = Join-Path $DistDir "lzc"
New-Item -ItemType Directory -Path $DistLzcDir -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $RootDir "lzc/run.sh") -Destination (Join-Path $DistLzcDir "run.sh") -Force
