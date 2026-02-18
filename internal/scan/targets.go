package scan

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// Target represents a resolved scan target.
type Target struct {
	Original string // the input string (hostname or CIDR)
	IP       string
	Hostname string
}

// ExpandTargets takes a list of target strings (hostnames, IPs, CIDRs)
// and resolves them into individual Target entries.
func ExpandTargets(inputs []string) ([]Target, error) {
	var targets []Target
	seen := make(map[string]bool)

	for _, input := range inputs {
		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}

		// Check if it's a CIDR
		if strings.Contains(input, "/") {
			hosts, err := expandCIDR(input)
			if err != nil {
				return nil, fmt.Errorf("expanding CIDR %q: %w", input, err)
			}
			for _, ip := range hosts {
				key := ip
				if !seen[key] {
					seen[key] = true
					targets = append(targets, Target{
						Original: input,
						IP:       ip,
					})
				}
			}
			continue
		}

		// Check if it's already an IP
		if ip := net.ParseIP(input); ip != nil {
			key := ip.String()
			if !seen[key] {
				seen[key] = true
				targets = append(targets, Target{
					Original: input,
					IP:       key,
				})
			}
			continue
		}

		// Treat as hostname — resolve
		ips, err := net.LookupHost(input)
		if err != nil {
			return nil, fmt.Errorf("resolving hostname %q: %w", input, err)
		}
		for _, ipStr := range ips {
			key := ipStr
			if !seen[key] {
				seen[key] = true
				targets = append(targets, Target{
					Original: input,
					IP:       key,
					Hostname: input,
				})
			}
		}
	}

	if len(targets) == 0 {
		return nil, fmt.Errorf("no valid targets after expansion")
	}
	return targets, nil
}

// LoadTargetsFile reads targets from a file, one per line.
func LoadTargetsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening targets file: %w", err)
	}
	defer f.Close()

	var targets []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading targets file: %w", err)
	}
	return targets, nil
}

func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	var ips []string
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		ips = append(ips, ip.String())
	}

	// Remove network and broadcast for IPv4 /31 and larger
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}

	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
