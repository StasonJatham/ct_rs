package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"software.sslmate.com/src/certspotter"
	"software.sslmate.com/src/certspotter/monitor"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

type entry struct {
	data    []byte
	precert bool
}

func load(path string) entry {
	der, err := os.ReadFile(path)
	check(err)
	return entry{der, strings.HasSuffix(path, ".tbs")}
}

func (item entry) identifiers() *certspotter.Identifiers {
	parse := certspotter.MakeCertInfoFromRawCert
	if item.precert {
		parse = certspotter.MakeCertInfoFromRawTBS
	}
	info, err := parse(item.data)
	check(err)
	names, err := info.ParseIdentifiers()
	check(err)
	return names
}

func domains(paths []string) {
	found := make(map[string]bool)
	for _, path := range paths {
		for _, name := range load(path).identifiers().DNSNames {
			name = strings.TrimSuffix(strings.TrimPrefix(name, "*."), ".")
			found[name] = true
			domain, err := publicsuffix.EffectiveTLDPlusOne(name)
			if err == nil && !strings.ContainsAny(domain, "*?") {
				found[domain] = true
			}
		}
	}
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Println(strings.Join(names, "\n"))
}

func main() {
	args := os.Args[1:]
	if args[0] == "--domains" {
		domains(args[1:])
		return
	}
	file, err := os.Open(args[0])
	check(err)
	rules, err := monitor.ReadWatchList(file)
	check(err)
	check(file.Close())
	iterations, err := strconv.Atoi(args[1])
	check(err)
	corpus := make([]entry, 0, len(args)-3)
	for _, name := range args[3:] {
		corpus = append(corpus, load(name))
	}
	if args[2] == "check" {
		flags := make([]byte, len(corpus))
		for index, item := range corpus {
			flags[index] = '0'
			if matched, _ := rules.Matches(item.identifiers()); matched {
				flags[index] = '1'
			}
		}
		fmt.Println(string(flags))
		return
	}
	expected, err := strconv.Atoi(args[2])
	check(err)
	scan := func(iterations int) int {
		hits := 0
		for i := 0; i < iterations; i++ {
			if matched, _ := rules.Matches(corpus[i%len(corpus)].identifiers()); matched {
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
