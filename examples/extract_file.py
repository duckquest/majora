# Note: In order to keep `majora.py` self-contained to a single file, we intentionally
# duplicate some of its code here. While this is not a great coding practice, it serves
# us well in "proof-of-concept" or "example" scripts.

############################################################
#
# Native imports
#
############################################################
import argparse
import datetime
import os
import sys


############################################################
#
# Python package imports
#
############################################################
# Requires `apt-get install sleuthkit` (on Ubuntu 24.04)
# and `pip install pytsk3`
import pytsk3


############################################################
#
# "Constants"
#
############################################################
DEFAULT_SECTOR_SIZE_BYTES = (512)


############################################################
#
# Argparse helpers
#
############################################################
def validate_filepath_is_readable(filepath: str):
    # Try and open the path as a readable file, excepting any
    # exceptions and instead raising argparse exceptions, if needed
    try:
        # Open the file to test the path
        with open(filepath, "r") as f:
            # On success, no action is needed
            pass
            
    # On failure to open the filepath as readable, we must raise
    # a detailed-enough exception
    except Exception as e:
        raise argparse.ArgumentTypeError(
            "'{}' does not represent a valid path to a readable file. "
            "Received '{}' upon attempting to open the file with read "
            "permissions.".format(filepath, e))
        
    return filepath


def validate_filepath_is_writable(filepath: str):
    # Try and open the path as a writable file, excepting any
    # exceptions and instead raising argparse exceptions, if needed
    try:
        # Open the file to test the path
        with open(filepath, "r+") as f:
            # On success, no action is needed
            pass

    # On failure to open the filepath as writable, we must raise
    # a detailed-enough exception
    except Exception as e:
        raise argparse.ArgumentTypeError(
            "'{}' does not represent a valid path to a writable file. "
            "Received '{}' upon attempting to open the file with write "
            "permissions.".format(filepath, e))

    return filepath
    
    
# Top level argument parsing helper
def handle_argparse():
    # Set up parser
    parser = argparse.ArgumentParser(
        description="Extract File: A simple utility script to extract files from images "
                    "and disks, used as a proof-of-concept to validate majora-decrypted "
                    "disks can break the confidentiality of an encrypted system in a "
                    "practically-relevant manner. ")
        
    # Create necessary argument groups
    required_args = parser.add_argument_group(
        "Required arguments")
    optional_args = parser.add_argument_group(
        "Optional arguments")

    # Add required arguments
    required_args.add_argument("--disk_path",
        help="The path (absolute or relative) to the readable \"*-flat.vmdk\" "
             "disk file. Note: This file is presumed to be decrypted; if it "
             "is still encrypted, use Majora to decrypt it.",
        type=validate_filepath_is_readable,
        required=True)

    required_args.add_argument("--absolute_file_path",
        help="The absolute path to the file a user wishes to extract from `--disk_path`. "
        	 "Note: If multiple files with this path exist (e.g., across separate partitions), "
        	 "the first instance found will be extracted.",
        type=str,
        required=True)
        
    # Add optional arguments
    optional_args.add_argument("--verbose", "-v",
        help="Enable verbose message output",
        action="store_true",
        default=False)
        
    optional_args.add_argument("--outfile", "-o",
        help="An optional path for which the extracted file will be written to, "
        	 "if it is successfully extracted. If provided, the path must lead "
        	 "to a writable location (if the file already exists, it will be truncated "
        	 "and overwritten). If not provided, the result will be output to a file "
             "named `<file_basename>_<timestamp>.out`",
        type=validate_filepath_is_writable)
            
    return parser
    

############################################################
#
# Utility functions
#
############################################################
# Print helper which allows a verbose flag to dictate when to print
# (or not to print) a "practically verbose" message
def print_verbose(args: argparse.Namespace, message: str):
    # If verbose is specified, print the message (otherwise,
    # do nothing)
    if args.verbose:
        print(message)


############################################################
#
# "Main" helper functions
#
############################################################    
# Based on parsed arguments, extract a file
def extract_file(args: argparse.Namespace):
    retval = -1
    
    print_verbose(args, "Attempting to extract '{}' from '{}'...".format(
    	args.absolute_file_path,
    	args.disk_path))
    
    # Prepare a default outfile path
    outfile_path = "{}_{date:%Y-%m-%dT%H%M%S}.out".format(
    	os.path.basename(args.absolute_file_path),
        date=datetime.datetime.now())
    
    # Get the supplied outfile path, if one exists
    if (None != args.outfile) and (0 != len(args.outfile)):
        outfile_path = args.outfile

    # Handle exceptions cleanly
    try:
        # "Load" the "image" (the disk)
        image_handle = pytsk3.Img_Info(args.disk_path)

        # Grab a list of partitions (volumes) from the image
        volumes = pytsk3.Volume_Info(image_handle)

        # Iterate each partition and check if the file exists
        for partition in volumes:

            # Try and open the user requested-file within the file system; if it does not exist,
            # simply continue to the next partition
            try:
                # "Open" the filesystem
                file_system = pytsk3.FS_Info(image_handle, offset=partition.start * DEFAULT_SECTOR_SIZE_BYTES)

                print("Located partition '{}' of size '{}''...".format(
                    partition.desc,
                    (partition.len * DEFAULT_SECTOR_SIZE_BYTES)))
                print_verbose(args, "Checking '{}' for file '{}'...".format(partition.desc, args.absolute_file_path))

                # Open the file and read the contents of the file into a buffer
                file_handle = file_system.open(args.absolute_file_path)
                file_size = file_handle.info.meta.size
                file_contents = file_handle.read_random(0, file_size)

                print("Successfully located '{}' of size '{}' within partition '{}' of disk '{}'. Extracting to '{}'".format(
                    args.absolute_file_path,
                    file_size,
                    partition.desc,
                    args.disk_path,
                    outfile_path))

                # Write the buffer to the outfile
                with open(outfile_path, "wb+") as f:
                    f.write(file_contents)

                # Consider this success and terminate early
                retval = 0
                break

            # Handle exceptions gracefully
            except Exception as e:
                print_verbose(args, "Warning: '{}'. Did not find '{}' in partition '{}'...".format(
                                    e,
                                    args.absolute_file_path,
                                    partition.desc))

    except Exception as e:
        print("Failed to extract file '{}'  from '{}'. Received exception: '{}'".format(
            args.absolute_file_path,
            args.disk_path,
            e))

    # Output some debug on failure
    if -1 == retval:
        print("Failed to locate file '{}' within {}...".format(args.absolute_file_path, args.disk_path))

    return retval
    
############################################################
#
# Main
#
############################################################
def main():
    retval = -1
        
    # Handle argument parsing and grab user inputs
    parser = handle_argparse()
    args = parser.parse_args()
    
    # Extract a file
    retval = extract_file(args)    
    
    return retval
    
    
if __name__ == "__main__":    
    retval = main()
    
    sys.exit(retval)
