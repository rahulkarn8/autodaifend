# How to Add Code to Projects and Run Scans

## Overview
The Auto Daifend platform requires a source code path to scan your project. This guide explains how to set up your project with source code.

## Setting Source Code Path

### Option 1: Specify Path When Creating Project
When creating a new project, you can specify the `source_path` field:
- **Absolute Path**: `/Users/username/my-project/src`
- **Relative Path**: `./my-project/src`
- **Leave Empty**: The system will use a default project-specific directory

### Option 2: Edit Existing Project
You can edit an existing project to add or update the source path.

## How It Works

1. **Project Creation**: When you create a project, you can optionally specify a `source_path` pointing to your source code directory.

2. **Scan Execution**: When you start a scan:
   - If `source_path` is specified in the project, it will be used
   - If not specified, a default directory will be created at `./scan_work/{project_id}/`
   - You can also override the path in the scan configuration

3. **Source Code Requirements**:
   - The path must point to a directory containing source code files
   - Supported file extensions: `.c`, `.cpp`, `.h`, `.hpp`, `.py`, `.java`, `.cs`
   - The scanner will recursively scan all files in the directory

## Example Workflow

### 1. Create Project with Source Path
```
Project Name: My Automotive Project
Source Path: /Users/developer/my-automotive-code
```

### 2. Start a Scan
- Go to the Scans page
- Click "New Scan"
- Select your project
- The scan will automatically use the project's source_path

### 3. View Results
- Scan results will show vulnerabilities found in your code
- Each finding includes file path and line number

## Troubleshooting

### Scan Fails with "Path not found"
- Ensure the `source_path` points to an existing directory
- Check file permissions
- Use absolute paths for better reliability

### No Vulnerabilities Found
- Verify the source_path contains source code files
- Check that file extensions are supported
- Ensure the directory is readable

### Default Directory
If you don't specify a source_path, the system creates:
```
./scan_work/{project_id}/
```
You can copy your source code to this directory, or update the project's source_path to point to your code location.

## Best Practices

1. **Use Absolute Paths**: More reliable than relative paths
2. **Organize Code**: Keep source code in a dedicated directory
3. **Version Control**: Link to your Git repository's working directory
4. **Update Paths**: If you move code, update the project's source_path

