#!/bin/bash
echo "Preparing release branch..."

# Get the actual file the symlink points to
REAL_PROTO_FILE=$(readlink ptx.proto)

if [ -z "$REAL_PROTO_FILE" ]; then
    echo "ptx.proto is not a symlink. Nothing to do."
    exit 0
fi

echo "Flattening symlink: ${REAL_PROTO_FILE} -> ptx.proto"

# Remove the symlink
rm ptx.proto

# Copy the real file to where the symlink was
cp "src/${REAL_PROTO_FILE}" "src/ptx.proto"

# Stage the changes for commit
git add src/ptx.proto

echo "Symlink flattened. Please commit the new concrete ptx.proto file."