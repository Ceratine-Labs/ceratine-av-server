package sources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

const lolrmmLicence = "https://raw.githubusercontent.com/magicsword-io/LOLRMM/HEAD/LICENSE"

type rmmTool struct {
	Name, Description string
	Details           struct {
		Website string
		// A list in newer entries, one object in older ones.
		PEMetadata        json.RawMessage
		InstallationPaths []string
	}
	Artifacts struct {
		Network []struct{ Domains []string }
	}
	CodeSigning struct {
		Certificates []struct {
			Signer string `json:"signer_name"`
		} `json:"certificates"`
	}
}
type peNames struct{ Filename, OriginalFileName, Product string }

func readLOLRMM(ctx context.Context, f *Fetcher, h *Haul) error {
	licence, err := f.text(ctx, lolrmmLicence, 64<<10)
	if err != nil {
		return err
	}
	h.Licence = string(licence)
	sum := sha256.New()
	err = f.get(ctx, "https://lolrmm.io/api/rmm_tools.json", func(r io.Reader) error {
		return parseLOLRMM(io.TeeReader(r, sum), h)
	})
	h.Revision = hex.EncodeToString(sum.Sum(nil))
	return err
}

// each decodes a JSON array one element at a time, so a 36 MB list never stands
// in memory twice.
func each[T any](r io.Reader, use func(T)) error {
	d := json.NewDecoder(r)
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return errors.New("it is not the list we know")
	}
	for d.More() {
		var v T
		if err := d.Decode(&v); err != nil {
			return errors.New("an entry in it is not as we know it")
		}
		use(v)
	}
	if _, err := d.Token(); err != nil {
		return errors.New("the list ends too early")
	}
	return nil
}

func parseLOLRMM(r io.Reader, h *Haul) error {
	at := map[string]int{}
	return each(r, func(t rmmTool) {
		key := Slug(t.Name)
		if t.Name == "" {
			return
		}
		if windowsOwn[key] {
			h.LeftOut["Part of Windows"]++
			return
		}
		names := toolNames(t.Name)
		files := append([]string{}, t.Details.InstallationPaths...)
		var pe []peNames
		if json.Unmarshal(t.Details.PEMetadata, &pe) != nil {
			var one peNames
			if json.Unmarshal(t.Details.PEMetadata, &one) == nil {
				pe = append(pe, one)
			}
		}
		for _, p := range pe {
			files = append(files, p.Filename, p.OriginalFileName)
			if len(p.Product) > 3 && akin(p.Product, t.Name) {
				names = append(names, p.Product)
			}
		}
		var m []Match
		for _, n := range names {
			m = append(m, Match{Type: Name, Value: Line(n, 100)})
		}
		for _, raw := range files {
			name, why := toolFile(raw)
			if name != "" {
				m = append(m, Match{Type: File, Value: name})
			} else if why != "" {
				h.LeftOut[why]++
			}
		}
		for _, n := range t.Artifacts.Network {
			for _, d := range n.Domains {
				if d = strings.ToLower(strings.TrimSpace(d)); domain.MatchString(d) && !sharedHost.MatchString(d) {
					m = append(m, Match{Type: Domain, Value: d})
				} else {
					h.LeftOut["Address too broad, or not an address"]++
				}
			}
		}
		for _, c := range t.CodeSigning.Certificates {
			if s := Line(c.Signer, 120); s != "" {
				if akin(s, t.Name) && !broadPublisher.MatchString(s) {
					m = append(m, Match{Type: Publisher, Value: s})
				} else {
					h.LeftOut["Publisher of other software too"]++
				}
			}
		}
		// The list names a few tools twice; they are one tool here.
		if i, ok := at[key]; ok {
			h.Threats[i].Matches = append(h.Threats[i].Matches, m...)
			h.LeftOut["Named twice, made one"]++
			return
		}
		at[key] = len(h.Threats)
		about := Sentence(t.Description, 140)
		if about == "" || strings.Contains(about, "is a remote monitoring and management (RMM) tool") {
			about = "Lets somebody see and control a computer from elsewhere."
		}
		h.Threats = append(h.Threats, Threat{
			Key: key, Slug: key, Name: t.Name, Kind: RemoteTool, Level: Low, About: about,
			Reference: "https://lolrmm.io/tools/" + strings.ReplaceAll(strings.ToLower(t.Name), " ", "_"), Matches: m,
		})
	})
}

var bracketed = regexp.MustCompile(`^(.*?)\s*\((?i:also known as |now |formerly |aka |of the )?([^)]*)\)\s*$`)

// toolNames are the product names in a title such as "GoToAssist (GoTo Resolve)".
func toolNames(title string) []string {
	m := bracketed.FindStringSubmatch(title)
	if m == nil {
		return []string{title}
	}
	out := []string{m[1]}
	// "ScreenConnect (Beta)" and "(of the VNC)" name no second product.
	if len(m[2]) > 4 && !strings.HasPrefix(title[len(m[1]):], " (of the") {
		out = append(out, m[2])
	}
	return out
}

var words = regexp.MustCompile(`[\p{L}\p{N}]{4,}`)

// akin: do two names share a word of four letters or more? "AnyDesk Software
// GmbH" and "AnyDesk" do; "Microsoft Corporation" and "CrossTec" do not.
func akin(a, b string) bool {
	b = strings.ToLower(strings.ReplaceAll(b, " ", ""))
	for _, w := range words.FindAllString(strings.ToLower(a), -1) {
		if !companyWord[w] && strings.Contains(b, w) {
			return true
		}
	}
	return false
}

var companyWord = set("software", "corporation", "corp", "company", "technologies", "technology", "limited", "gmbh", "inc", "remote", "desktop", "control", "support", "systems", "agent", "connect", "access", "solutions", "international", "group", "holdings", "services", "manager", "server", "client", "viewer", "developer", "source", "open")

// broadPublisher makes much more than the tool the list puts it under: taking
// the publisher as a sign would name half of what runs on a computer.
var broadPublisher = regexp.MustCompile(`(?i)microsoft|google|adobe|symantec|tencent|taobao|alibaba|yandex|\beset\b|openvpn|zoho|\bquest\b|comodo|rapid7|apple|sophos`)

var programFile = regexp.MustCompile(`^[\p{L}\p{N}_*][\p{L}\p{N}_ .()*+-]*\.(exe|msi|sys)$`)

// toolFile is the file name at the end of a path, when it can stand for the tool.
func toolFile(raw string) (name, why string) {
	raw = strings.TrimSpace(raw)
	name = strings.ToLower(raw[strings.LastIndexAny(raw, `\/`)+1:])
	if !programFile.MatchString(name) {
		return "", ""
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".exe"), ".msi"), ".sys")
	plain, _, wild := strings.Cut(stem, "*")
	plain = strings.Trim(plain, " ._-")
	if commonFile[plain] || windowsFile[stem] || (wild && len(plain) < 5) || len(plain) < 3 {
		return "", "File name too common to mean the tool"
	}
	return name, ""
}

var domain = regexp.MustCompile(`^(\*\.)?([a-z0-9*-]+\.)+[a-z]{2,}$`)
var sharedHost = regexp.MustCompile(`^(\*\.)?((raw|objects)\.githubusercontent|github|google|googleapis|microsoft|amazonaws|windows|azurewebsites|cloudfront|cloudflare|apple)\.(com|net)$`)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range v {
		m[s] = true
	}
	return m
}

// windowsOwn are entries that are on every Windows computer.
var windowsOwn = set("mstsc-exe-microsoft-remote-desktop-connection")

// commonFile names say nothing about whose program they are.
var commonFile = set("agent", "agents", "agentu", "app", "client", "config", "connect", "console", "dashboard", "engine", "helper", "host", "install", "installer", "installshield setup", "launcher", "main", "manager", "monitor", "rd", "rdp", "remote", "rmm", "rmm.agent", "run", "server", "service", "setup", "si", "start", "support", "supporttool", "tray", "ultimate", "update", "updater", "upgrade", "upload", "user", "vhost", "viewer", "win-installer", "agent-windows-amd64", "agentsetup", "svchost-windows-amd64", "nuke32", "remoteview", "rviewer", "wec_launcher", "edocument")

// windowsFile are Windows' own program names.
var windowsFile = set("backgroundtaskhost", "cmd", "conhost", "consent", "csrss", "ctfmon", "dllhost", "dwm", "explorer", "fontdrvhost", "lsass", "lsm", "msiexec", "mstsc", "notepad", "powershell", "regsvr32", "rundll32", "runtimebroker", "searchhost", "searchindexer", "services", "sihost", "smss", "spoolsv", "svchost", "taskhost", "taskhostw", "taskmgr", "wininit", "winlogon", "wmiprvse", "wscript", "cscript", "wuauclt", "java", "javaw", "node", "python", "pythonw", "curl", "ssh")
