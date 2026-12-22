package main

import (
	"os"

	"aws-infra-auditor/internal/cli"
)

func main() { os.Exit(cli.Execute()) }
