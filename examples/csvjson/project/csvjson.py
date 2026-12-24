"""Read a CSV table on stdin and write an array of JSON objects."""
import argparse
import csv
import json
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.parse_args()
    rows = list(csv.DictReader(sys.stdin))
    print(json.dumps(rows, ensure_ascii=False))


if __name__ == "__main__":
    main()
