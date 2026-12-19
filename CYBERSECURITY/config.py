
from pathlib import Path

# Main project directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Project directories
DATA_DIR = PROJECT_ROOT / "data"
FULL_DATA_DIR = DATA_DIR / "full"
TEST_DATA_DIR = DATA_DIR / "test_small"

REPORTS_DIR = PROJECT_ROOT / "reports"
SECURITY_LOGS_DIR = PROJECT_ROOT / "security_logs"
SECURITY_BASELINE_DIR = PROJECT_ROOT / "security_baseline"

# Security settings
HASH_ALGORITHM = "sha256"

MAX_UPLOAD_SIZE_MB = 10

ALLOWED_FILE_EXTENSIONS = {
    ".json",
    ".pdf",
    ".csv"
}


def validate_file_extension(filename):
    """Check whether a file extension is permitted."""

    extension = Path(filename).suffix.lower()

    return extension in ALLOWED_FILE_EXTENSIONS


def validate_file_size(file_size):
    """Check whether a file is within the size limit."""

    maximum_size = MAX_UPLOAD_SIZE_MB * 1024 * 1024

    return 0 <= file_size <= maximum_size


if __name__ == "__main__":

    print("===== SECURITY CONFIGURATION =====")

    print("Project:", PROJECT_ROOT)
    print("Hash algorithm:", HASH_ALGORITHM)
    print("Maximum file size:", MAX_UPLOAD_SIZE_MB, "MB")

    print("\nFile extension test:")
    print("contract.pdf:", validate_file_extension("contract.pdf"))
    print("script.exe:", validate_file_extension("script.exe"))

    print("\nFile size test:")
    print("5 MB:", validate_file_size(5 * 1024 * 1024))
    print("15 MB:", validate_file_size(15 * 1024 * 1024))
