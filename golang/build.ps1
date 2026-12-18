<#
.SYNOPSIS
    Compiles a Go package for multiple platforms and architectures.

.DESCRIPTION
    This PowerShell script compiles a Go package for an extended list of target platforms
    (Windows, macOS, Linux) and architectures. For each build, it creates a corresponding
    directory structure (e.g., 'linux/amd64') and saves the resulting executable in that folder.

.PARAMETER Package
    The path of the Go package to compile. For example: 'github.com/your-user/your-repo'.
    This parameter is required.

.EXAMPLE
    .\generate.ps1 -Package "github.com/your-user/your-project"

    This command compiles the 'your-project' package for all listed platforms
    and organizes the binaries into folders such as 'windows/amd64', 'linux/arm64', etc.
#>
[CmdletBinding()]
param (
    [Parameter(Mandatory = $true, HelpMessage = "The Go package to compile")]
    [string]$Package
)

# Split the package path by '/' and select the last segment as the package name.
$packageName = $Package.Split('/')[-1]

# Extended list of target platforms.
$platforms = @(
    "darwin/amd64",
    "darwin/arm64",
    "linux/amd64",
    "linux/arm64",
    "linux/arm",
    "linux/386",
    "windows/386",
    "windows/amd64",
    "windows/arm64"
)

# Iterate over each target platform.
foreach ($platform in $platforms) {

    # Split the platform string to extract the OS and architecture.
    $platformSplit = $platform.Split('/')
    $GOOS = $platformSplit[0]
    $GOARCH = $platformSplit[1]

    # Set the output directory name based on the platform.
    $outputDir = $platform

    # Create the output directory if it does not already exist.
    if (-not (Test-Path -Path $outputDir -PathType Container)) {
        Write-Host "Creating directory: $outputDir"
        New-Item -Path $outputDir -ItemType Directory | Out-Null
    }

    # Build the output file name.
    $outputFileName = "$($packageName)-$($GOOS)-$($GOARCH)"

    # Append the .exe extension for Windows builds.
    if ($GOOS -eq "windows") {
        $outputFileName += ".exe"
    }

    # Safely construct the full output file path.
    $fullOutputPath = Join-Path -Path $outputDir -ChildPath $outputFileName

    Write-Host "Building for $($GOOS)/$($GOARCH)..."

    # Set Go cross-compilation environment variables.
    $env:GOOS = $GOOS
    $env:GOARCH = $GOARCH

    # Run go build with the full output path.
    go build -o $fullOutputPath $Package

    # Check the exit code of the last command.
    if ($LASTEXITCODE -ne 0) {
        Write-Error "An error occurred while building for $($platform)! Aborting script execution..."
        exit 1
    }
}

Write-Host "Builds completed successfully! Output files are organized in their respective folders."
