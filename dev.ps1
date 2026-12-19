# Start the platform: backend agent (port 8123) + frontend (port 3000) in one console.
# Ctrl-C tears both down: the console interrupt reaches both processes, and the finally block
# then waits for the agent to finish its own shutdown before tree-killing whatever is left (uv
# spawns python as a child, so a plain Stop-Process on uv alone would orphan the actual server).
#
#   .\dev.ps1              # rebuilds the local sandbox image first if agent/sandbox-image/ changed
#   .\dev.ps1 -NoRebuild   # skip that check
#   -ShutdownTimeout 30    # seconds an agent gets to shut down cleanly before it is force-killed
param([switch]$NoRebuild, [int]$ShutdownTimeout = 30)

Set-Location $PSScriptRoot

# Stops the process listening on $Port (or $ProcessId). An agent started by `python main.py` wrote
# a shutdown token to <temp>\ratifyr-agent\shutdown-<port>.token (agent/src/scratch.py; <temp> is Python's
# tempfile.gettempdir(): TMPDIR, TEMP or TMP, the first one set): POST it to /admin/shutdown and the agent
# runs its own shutdown -- cancels graph runs and stops their CLI turns inside the sandboxes --
# before exiting. taskkill /F alone skips all of that, and a turn left running keeps editing the
# session's workspace with nobody waiting on it. Only after $ShutdownTimeout seconds (or straight
# away for a process that was never asked and isn't already stopping) is it force-killed.
# Not CTRL_BREAK via GenerateConsoleCtrlEvent: that reaches only processes in a process group on
# THIS console -- Start-Process can't create one, and a leftover agent from another console is
# out of reach entirely.
function Stop-AgentGracefully([int]$ProcessId, [int]$Port, [switch]$AlreadyStopping) {
    $asked = $false
    $temp = @($env:TMPDIR, $env:TEMP, $env:TMP) | Where-Object { $_ } | Select-Object -First 1
    $tokenFile = Join-Path $temp "ratifyr-agent\shutdown-$Port.token"
    if (Test-Path $tokenFile) {
        try {
            $token = (Get-Content -Raw $tokenFile).Trim()
            Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/admin/shutdown" `
                -Headers @{ "x-aidw-shutdown-token" = $token } -TimeoutSec 5 | Out-Null
            $asked = $true
            Write-Host "agent on port $Port is shutting down -- waiting up to $ShutdownTimeout s"
        }
        catch {
            # Normal after Ctrl-C: the agent already stopped listening while it shuts down.
            Write-Host "shutdown request to port $Port not accepted: $($_.Exception.Message)"
        }
    }
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $proc) { return }
    if (($asked -or $AlreadyStopping) -and $proc.WaitForExit($ShutdownTimeout * 1000)) { return }
    Write-Host "PID $ProcessId ($($proc.ProcessName)) still running -- force-killing it"
    taskkill /PID $ProcessId /T /F | Out-Null
}

# The local sandbox tag was renamed ai-dev-workflow-sandbox -> ratifyr-sandbox (2026-11-22). Never
# retagged silently: say so once, on a machine that has only the old tag.
if (-not (docker image inspect ratifyr-sandbox:latest --format '{{.Id}}' 2>$null) -and (docker image inspect ai-dev-workflow-sandbox:latest --format '{{.Id}}' 2>$null)) {
    Write-Host "the local sandbox tag is now ratifyr-sandbox:latest -- rebuild, or keep your build: docker tag ai-dev-workflow-sandbox:latest ratifyr-sandbox:latest"
}

if (-not $NoRebuild) {
    # Stale = any tracked build input newer than the image: agent/sandbox-image/ plus the agent/src
    # modules the Dockerfile COPYs through its `src` build context. Safe while sessions run:
    # local_docker.py compares image IDs on reattach and recreates containers off a new build.
    $built = docker image inspect ratifyr-sandbox:latest --format '{{.Created}}' 2>$null
    $newest = (git ls-files agent/sandbox-image agent/src/gates agent/src/config_names.py agent/src/full_read_checks.py agent/src/failure_classification.py agent/src/text_truncate.py agent/src/probe_schema.py | Get-Item | Measure-Object LastWriteTime -Maximum).Maximum
    if (-not $built -or [datetime]($built -replace '\.\d+', '') -lt $newest) {
        Write-Host "sandbox image older than agent/sandbox-image/ -- rebuilding (-NoRebuild to skip)"
        # A fresh AIDW_LATEST_REFRESH re-pulls the latest agent CLIs + skill packs (the Dockerfile's
        # "latest upstream" tail layers) instead of reusing whatever the layer cache last fetched.
        # --pull: the pinned base and the other FROM images are re-checked against the registry, not
        # taken from whatever this machine cached at its last build.
        # BASE_IMAGE is ratifyr/images' toolchain, pinned by digest in .github/base-images.lock, as
        # ci.yml and release.yml pass it (the Dockerfile's own default is an all-zero placeholder).
        # AIDW_TOOLCHAIN_IMAGE names a local build instead (an image id or a local name such as
        # ratifyr-toolchain:dev); a local base is never pulled.
        # AIDW_SCANBASE_IMAGE / AIDW_CODESCAN_IMAGE do the same for the two scanner images.
        # @(...) around the whole if: a one-item result unrolls to a bare string, and splatting a
        # string passes it one character at a time (- - p u l l).
        $lockedBase = (Select-String -Path .github\base-images.lock -Pattern '^BASE_IMAGE=').Line
        $base = @(if ($env:AIDW_TOOLCHAIN_IMAGE) { "--build-arg", "BASE_IMAGE=$env:AIDW_TOOLCHAIN_IMAGE" } else { "--pull", "--build-arg", $lockedBase })
        if ($env:AIDW_SCANBASE_IMAGE) { $base += @("--build-arg", "SCANBASE_IMAGE=$env:AIDW_SCANBASE_IMAGE") }
        if ($env:AIDW_CODESCAN_IMAGE) { $base += @("--build-arg", "CODESCAN_IMAGE=$env:AIDW_CODESCAN_IMAGE") }
        docker build @base --build-context src=agent/src --build-context repo=. --build-arg "AIDW_LATEST_REFRESH=$(Get-Date -Format o)" -t ratifyr-sandbox:latest agent/sandbox-image
        if ($LASTEXITCODE) { throw "sandbox image build failed" }
    }
}

# The ratifyr/stacks templates (agent/templates): fetched when missing or older than the lock, unless
# AIDW_TEMPLATES_DIR points the agent at a checkout of its own. A sibling ..\stacks clone serves the
# fetch when TEMPLATES_REPO is unset (the lock's sha still applies), so no network is needed.
$resolved = Join-Path $PSScriptRoot "agent\templates\resolved.txt"
$lock = Join-Path $PSScriptRoot "agent\templates.lock.json"
if (-not $env:AIDW_TEMPLATES_DIR -and (-not (Test-Path $resolved) -or (Get-Item $lock).LastWriteTime -gt (Get-Item $resolved).LastWriteTime)) {
    $sibling = Join-Path (Split-Path $PSScriptRoot) "stacks"
    if (-not $env:TEMPLATES_REPO -and (Test-Path (Join-Path $sibling ".git"))) { $env:TEMPLATES_REPO = $sibling }
    # Git for Windows ships sh beside git (cmd\git.exe -> bin\sh.exe) when sh is not on PATH.
    $sh = (Get-Command sh -ErrorAction SilentlyContinue).Source
    if (-not $sh) { $sh = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) "bin\sh.exe" }
    & $sh (Join-Path $PSScriptRoot "agent\fetch-templates.sh")
    if ($LASTEXITCODE) { throw "fetching the templates failed (agent/fetch-templates.sh)" }
}

# Free the ports first: a leftover agent/next dev (another console, a crashed run, an AI
# session's background shell) otherwise makes the new one die with WinError 10048.
# /T also takes down anything the listener spawned (next dev's workers).
foreach ($port in 8123, 3000) {
    $owners = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($procId in $owners) {
        $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        Write-Host "port $port in use by PID $procId ($($proc.ProcessName)) -- stopping it"
        Stop-AgentGracefully -ProcessId $procId -Port $port
    }
}

# The sessions database: a PostgreSQL container (ratifyr-dev-postgres, its data in the ratifyr-dev-pgdata volume)
# on 127.0.0.1, from the image docker-compose.yml pins (Renovate bumps it there; a new pin recreates the container
# on the same volume). The values the agent needs are added to .env once, when missing: AIDW_DB_HOST and three
# random passwords, never printed. db_bootstrap then creates the roles and the database if missing and applies
# every pending migration: no agent runs at this point, and the agent never migrates by itself.
function Get-DevSetting([string]$Name) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ($value) { return $value }
    $line = Get-Content .env -ErrorAction SilentlyContinue | Where-Object { $_ -match "^\s*$Name\s*=" } | Select-Object -Last 1
    if ($line) { return ($line -replace "^\s*$Name\s*=\s*", "").Trim().Trim('"', "'") }
}
$added = [ordered]@{}
if (-not (Get-DevSetting AIDW_DB_HOST)) { $added.AIDW_DB_HOST = "localhost" }
foreach ($name in "POSTGRES_PASSWORD", "AIDW_DB_OWNER_PASSWORD", "AIDW_DB_PASSWORD") {
    if (-not (Get-DevSetting $name)) {
        $bytes = New-Object byte[] 24
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $added[$name] = -join ($bytes | ForEach-Object { $_.ToString("x2") })
    }
}
if ($added.Count) {
    $text = -join ($added.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)`n" })
    $raw = Get-Content -Raw .env -ErrorAction SilentlyContinue
    if ($raw -and -not $raw.EndsWith("`n")) { $text = "`n$text" }
    Add-Content .env -Value $text -NoNewline
    Write-Host "added $($added.Keys -join ', ') to .env for the local database"
}
$pgImage = (Select-String -Path docker-compose.yml -Pattern '^\s*image:\s*(postgres:\S+)').Matches[0].Groups[1].Value
$pgPort = Get-DevSetting AIDW_DB_PORT
if (-not $pgPort) { $pgPort = "5432" }
$pgCurrent = docker container inspect ratifyr-dev-postgres --format '{{.Config.Image}}' 2>$null
if ($pgCurrent -ne $pgImage) {
    if ($pgCurrent) { docker rm -f ratifyr-dev-postgres | Out-Null }
    # -e with no value: docker reads the password from this process's environment, never from a command line.
    $env:POSTGRES_PASSWORD = Get-DevSetting POSTGRES_PASSWORD
    docker run -d --name ratifyr-dev-postgres --restart unless-stopped --shm-size 256m -p "127.0.0.1:${pgPort}:5432" `
        -v ratifyr-dev-pgdata:/var/lib/postgresql -e POSTGRES_PASSWORD $pgImage | Out-Null
    if ($LASTEXITCODE) { throw "starting the PostgreSQL container failed (docker run $pgImage)" }
}
else {
    docker start ratifyr-dev-postgres | Out-Null
}
Push-Location agent
try { uv run python -m src.db_bootstrap --apply }
finally { Pop-Location }
if ($LASTEXITCODE) { throw "setting up the database failed (cd agent; uv run python -m src.db_bootstrap --apply)" }

# The agent's default sandbox image is the published one, pinned by digest; a dev run uses the local
# build above instead (an unqualified name, so local_docker.py never pulls it -- Docker Hub could
# serve anyone's image under that name). An explicit AIDW_SANDBOX_IMAGE in the shell wins.
if (-not $env:AIDW_SANDBOX_IMAGE) { $env:AIDW_SANDBOX_IMAGE = "ratifyr-sandbox:latest" }

$agent = Start-Process -FilePath "uv" -ArgumentList "run", "python", "main.py" `
    -WorkingDirectory "$PSScriptRoot\agent" -PassThru -NoNewWindow

try {
    npm.cmd run dev
}
finally {
    if ($agent -and -not $agent.HasExited) {
        # Ctrl-C already reached the agent too, so it may be mid-shutdown: wait for it either way.
        Stop-AgentGracefully -ProcessId $agent.Id -Port 8123 -AlreadyStopping
    }
}
