package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"software.sslmate.com/src/certspotter"
	"software.sslmate.com/src/certspotter/monitor"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	args := os.Args[1:]
	file, err := os.Open(args[0])
	check(err)
	rules, err := monitor.ReadWatchList(file)
	check(err)
	check(file.Close())
	iterations, err := strconv.Atoi(args[1])
	check(err)
	expected, err := strconv.Atoi(args[2])
	check(err)
	corpus := make([][]byte, 0, len(args)-3)
	for _, name := range args[3:] {
		der, err := os.ReadFile(name)
		check(err)
		corpus = append(corpus, der)
	}
	scan := func(iterations int) int {
		hits := 0
		for i := 0; i < iterations; i++ {
			info, err := certspotter.MakeCertInfoFromRawCert(corpus[i%len(corpus)])
			check(err)
			names, err := info.ParseIdentifiers()
			check(err)
			if matched, _ := rules.Matches(names); matched {
				hits++
			}
		}
		return hits
	}
	scan(10_000)
	start := time.Now()
	hits := scan(iterations)
	elapsed := time.Since(start)
	if hits != expected {
		panic(fmt.Sprintf("expected %d hits, got %d", expected, hits))
	}
	fmt.Printf("%.0f\n", float64(iterations)/elapsed.Seconds())
}
