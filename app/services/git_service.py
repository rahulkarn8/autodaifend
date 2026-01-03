"""Git integration service for project management."""
import os
import subprocess
import shutil
import tempfile
from typing import Optional, Dict, Any, Tuple
from pathlib import Path
from urllib.parse import urlparse


class GitService:
    """Service for git operations: clone, init, checkout, etc."""

    @staticmethod
    def is_git_repo(path: str) -> bool:
        """Check if a directory is a git repository."""
        return os.path.isdir(os.path.join(path, ".git"))

    @staticmethod
    def clone_repository(
        git_url: str,
        target_path: str,
        branch: str = "main",
        username: Optional[str] = None,
        token: Optional[str] = None,
        depth: Optional[int] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Clone a git repository to target_path.
        
        Returns:
            (success: bool, message: str, metadata: dict)
        """
        try:
            # Prepare git URL with credentials if provided
            clone_url = git_url
            if username and token:
                # Insert credentials into URL
                parsed = urlparse(git_url)
                if parsed.scheme in ("http", "https"):
                    clone_url = f"{parsed.scheme}://{username}:{token}@{parsed.netloc}{parsed.path}"
                elif parsed.scheme == "" and "@" not in parsed.path:
                    # SSH format without credentials
                    clone_url = git_url

            # Ensure target directory parent exists
            target_parent = os.path.dirname(target_path) or "."
            os.makedirs(target_parent, exist_ok=True)

            # If target exists and is not empty, fail
            if os.path.exists(target_path):
                if os.listdir(target_path):
                    return False, f"Target directory {target_path} already exists and is not empty", {}

            # Build git clone command
            cmd = ["git", "clone"]
            if branch:
                cmd.extend(["-b", branch])
            if depth:
                cmd.extend(["--depth", str(depth)])
            cmd.extend([clone_url, target_path])

            # Run clone
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,  # 5 minute timeout
            )

            if result.returncode != 0:
                error_msg = result.stderr or result.stdout or "Unknown git error"
                # Don't expose credentials in error messages
                if username or token:
                    error_msg = error_msg.replace(username or "", "***").replace(token or "", "***")
                return False, f"Git clone failed: {error_msg}", {}

            # Get commit hash
            commit_hash = GitService.get_current_commit(target_path)
            branch_name = GitService.get_current_branch(target_path)

            metadata = {
                "clone_url": git_url,  # Store original URL (without credentials)
                "branch": branch_name or branch,
                "commit": commit_hash,
                "remote_url": GitService.get_remote_url(target_path),
            }

            return True, f"Successfully cloned repository to {target_path}", metadata

        except subprocess.TimeoutExpired:
            return False, "Git clone timed out after 5 minutes", {}
        except Exception as e:
            return False, f"Git clone error: {str(e)}", {}

    @staticmethod
    def init_repository(path: str, initial_commit: bool = False) -> Tuple[bool, str]:
        """
        Initialize a git repository in the given path.
        
        Returns:
            (success: bool, message: str)
        """
        try:
            if not os.path.exists(path):
                os.makedirs(path, exist_ok=True)

            if GitService.is_git_repo(path):
                return True, f"Git repository already exists at {path}"

            # Initialize git repo
            result = subprocess.run(
                ["git", "init"],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode != 0:
                return False, f"Git init failed: {result.stderr or result.stdout}"

            # Create initial commit if requested
            if initial_commit:
                # Create .gitignore if it doesn't exist
                gitignore_path = os.path.join(path, ".gitignore")
                if not os.path.exists(gitignore_path):
                    with open(gitignore_path, "w") as f:
                        f.write("# AutoDaifend generated\n*.pyc\n__pycache__/\n*.log\n")

                # Add all files
                subprocess.run(["git", "add", "."], cwd=path, capture_output=True, timeout=30)
                # Create initial commit
                subprocess.run(
                    ["git", "commit", "-m", "Initial commit (AutoDaifend)"],
                    cwd=path,
                    capture_output=True,
                    timeout=30,
                )

            return True, f"Git repository initialized at {path}"

        except subprocess.TimeoutExpired:
            return False, "Git init timed out"
        except Exception as e:
            return False, f"Git init error: {str(e)}"

    @staticmethod
    def get_current_commit(path: str) -> Optional[str]:
        """Get the current commit hash of the repository."""
        try:
            if not GitService.is_git_repo(path):
                return None

            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=10,
            )

            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except Exception:
            return None

    @staticmethod
    def get_current_branch(path: str) -> Optional[str]:
        """Get the current branch name."""
        try:
            if not GitService.is_git_repo(path):
                return None

            result = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=10,
            )

            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except Exception:
            return None

    @staticmethod
    def get_remote_url(path: str, remote_name: str = "origin") -> Optional[str]:
        """Get the remote URL for the repository."""
        try:
            if not GitService.is_git_repo(path):
                return None

            result = subprocess.run(
                ["git", "remote", "get-url", remote_name],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=10,
            )

            if result.returncode == 0:
                url = result.stdout.strip()
                # Remove credentials from URL for storage
                parsed = urlparse(url)
                if parsed.username or parsed.password:
                    return f"{parsed.scheme}://{parsed.hostname}{parsed.path}"
                return url
            return None
        except Exception:
            return None

    @staticmethod
    def checkout_branch(path: str, branch: str) -> Tuple[bool, str]:
        """Checkout a specific branch."""
        try:
            if not GitService.is_git_repo(path):
                return False, "Not a git repository"

            result = subprocess.run(
                ["git", "checkout", branch],
                cwd=path,
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode != 0:
                # Try to fetch and checkout if branch doesn't exist locally
                subprocess.run(["git", "fetch", "origin"], cwd=path, capture_output=True, timeout=30)
                result = subprocess.run(
                    ["git", "checkout", "-b", branch, f"origin/{branch}"],
                    cwd=path,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )

            if result.returncode == 0:
                return True, f"Checked out branch: {branch}"
            return False, f"Failed to checkout branch: {result.stderr or result.stdout}"

        except Exception as e:
            return False, f"Checkout error: {str(e)}"

    @staticmethod
    def validate_git_url(url: str) -> bool:
        """Validate if a URL looks like a valid git repository URL."""
        if not url or not url.strip():
            return False

        parsed = urlparse(url)
        # Check for common git URL patterns
        valid_schemes = ("http", "https", "git", "ssh", "")
        if parsed.scheme not in valid_schemes:
            return False

        # Check for common git hosting patterns
        if any(host in (parsed.netloc or parsed.path) for host in ["github.com", "gitlab.com", "bitbucket.org", "gitea", "git"]):
            return True

        # Allow SSH format (git@host:path)
        if "@" in url and ":" in url:
            return True

        # Allow file:// URLs
        if parsed.scheme == "file":
            return True

        return True  # Be permissive for custom git servers

