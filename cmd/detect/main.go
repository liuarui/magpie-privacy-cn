package main

import (
	"fmt"
	"os"

	"github.com/liuarui/magpie-privacy-cn/internal/detector"
	"github.com/liuarui/magpie-privacy-cn/internal/protocol"
)

var version = "dev"

func main() {
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--version", "-version":
			fmt.Println(version)
			return
		case "--help", "-h":
			fmt.Println("magpie-privacy-cn: Magpie privacyModels detector")
			return
		}
	}
	d := detector.New()
	if err := protocol.Serve(os.Stdin, os.Stdout, "magpie-privacy-cn/"+version, "cpu", d.Scan); err != nil {
		fmt.Fprintln(os.Stderr, "magpie-privacy-cn:", err)
		os.Exit(1)
	}
}
