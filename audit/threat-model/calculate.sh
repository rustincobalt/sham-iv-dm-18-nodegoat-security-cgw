#!/bin/bash
export PYTHONIOENCODING=utf-8

while read -r id vector || [[ -n "$id" ]]; do
    echo "$id"
    python cvss.py "$vector"
    echo
done < cvss_vectors.txt | tee cvss_results.txt