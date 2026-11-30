package dataplane

import (
	"bufio"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"calico-netdiag/pkg/model"
)

const defaultBirdSocket = "/var/run/calico/bird.ctl"

var (
	reBIRDRoutes = regexp.MustCompile(`(?i)Routes:\s+(\d+)\s+imported,\s+(\d+)\s+exported`)
)

// QueryBIRDProtocols queries BIRD's Unix control socket directly with `show protocols all` (no birdcl binary needed).
func QueryBIRDProtocols(socketPath, nodeName string) []model.BIRDProtocol {
	if socketPath == "" {
		socketPath = defaultBirdSocket
	}
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	reader := bufio.NewReader(conn)
	// Read greeting line (e.g., "0001 BIRD v0.3.3+birdv1.6.8 ready.")
	if _, err := reader.ReadString('\n'); err != nil {
		return nil
	}
	if _, err := conn.Write([]byte("show protocols all\n")); err != nil {
		return nil
	}

	var lines []string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "0000") {
			break
		}
		lines = append(lines, trimmed)
	}
	return ParseBIRDProtocolsOutput(strings.Join(lines, "\n"), nodeName)
}

// ParseBIRDProtocolsOutput parses raw BIRD control socket or birdcl `show protocols [all]` output,
// including Neighbor address, Neighbor AS, Imported/Exported route counts, and Last error.
func ParseBIRDProtocolsOutput(raw, nodeName string) []model.BIRDProtocol {
	var out []model.BIRDProtocol
	for _, rawLine := range strings.Split(raw, "\n") {
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		content := rawLine
		trimmedLeft := strings.TrimLeft(rawLine, " \t")
		wasIndented := len(trimmedLeft) < len(rawLine)

		// Strip BIRD numeric response codes like "1002-" or "1006-" while preserving indentation after the code
		if len(trimmedLeft) >= 5 && isDigits(trimmedLeft[:4]) && (trimmedLeft[4] == '-' || trimmedLeft[4] == ' ') {
			content = trimmedLeft[5:]
			wasIndented = strings.HasPrefix(content, " ") || strings.HasPrefix(content, "\t")
		}

		trimmed := strings.TrimSpace(content)
		if trimmed == "" || strings.HasPrefix(trimmed, "name ") || strings.HasPrefix(trimmed, "BIRD ") {
			continue
		}

		// Indented detail line inside `show protocols all` block
		if wasIndented && len(out) > 0 {
			cur := &out[len(out)-1]
			lower := strings.ToLower(trimmed)
			switch {
			case strings.HasPrefix(lower, "neighbor address:"):
				addr := strings.TrimSpace(trimmed[len("Neighbor address:"):])
				if ip := net.ParseIP(addr); ip != nil {
					cur.PeerIP = ip.String()
				}
			case strings.HasPrefix(lower, "neighbor as:"):
				asnStr := strings.TrimSpace(trimmed[len("Neighbor AS:"):])
				if asn, err := strconv.Atoi(asnStr); err == nil && asn > 0 {
					cur.PeerASN = asn
				}
			case strings.HasPrefix(lower, "routes:"):
				if m := reBIRDRoutes.FindStringSubmatch(trimmed); len(m) == 3 {
					cur.ImportedRoutes, _ = strconv.Atoi(m[1])
					cur.ExportedRoutes, _ = strconv.Atoi(m[2])
				}
			case strings.HasPrefix(lower, "last error:"):
				cur.LastError = strings.TrimSpace(trimmed[len("Last error:"):])
			}
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 5 {
			continue
		}
		proto := model.BIRDProtocol{
			Name:  fields[0],
			Proto: fields[1],
			Table: fields[2],
			State: fields[3],
			Since: fields[4],
			Node:  nodeName,
		}
		if len(fields) >= 6 {
			// Sometimes Since includes date + time (e.g. "2026-09-19 10:00:00") + info ("Established")
			if strings.Contains(fields[5], ":") && len(fields) >= 7 {
				proto.Since = fields[4] + " " + fields[5]
				proto.Info = strings.Join(fields[6:], " ")
			} else if strings.Contains(fields[5], ":") && len(fields) == 6 {
				proto.Since = fields[4] + " " + fields[5]
			} else {
				proto.Info = strings.Join(fields[5:], " ")
			}
		}
		if strings.EqualFold(proto.Proto, "BGP") {
			proto.PeerIP = extractPeerIPFromName(proto.Name)
		}
		out = append(out, proto)
	}
	return out
}

func extractPeerIPFromName(name string) string {
	for _, prefix := range []string{"Mesh_", "Node_", "Global_"} {
		if strings.HasPrefix(name, prefix) {
			candidate := strings.ReplaceAll(strings.TrimPrefix(name, prefix), "_", ".")
			if ip := net.ParseIP(candidate); ip != nil {
				return ip.String()
			}
		}
	}
	return ""
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}
