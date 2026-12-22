// Command shout prints its first argument through calls.Shout, so a binary
// built from it holds strings.ToUpper for the binary mode test.
package main

import (
	"fmt"
	"os"

	"example.com/vulncheckfixture/calls"
)

func main() {
	fmt.Println(calls.Shout(os.Args[1]))
}
