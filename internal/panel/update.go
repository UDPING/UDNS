package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

const releasesAPI = "https://api.github.com/repos/" + version.ReleaseRepo + "/releases/latest"

func versionString() string { return version.Version }

type release struct {
	Tag       string `json:"tag_name"`
	Published string `json:"published_at"`
	Body      string `json:"body"`
	Assets    []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func fetchRelease(ctx context.Context) (*release, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", releasesAPI, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errors.New("no release published yet")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub: %s", resp.Status)
	}
	var r release
	return &r, json.NewDecoder(resp.Body).Decode(&r)
}

// newer compares v1.2.3 style tags.
func newer(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(strings.Split(a, "-")[0], "v"), "."), strings.Split(strings.TrimPrefix(strings.Split(b, "-")[0], "v"), ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscan(pa[i], &x)
		}
		if i < len(pb) {
			fmt.Sscan(pb[i], &y)
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// checkUpdate asks GitHub for the latest release and stores what it found.
func (p *Panel) checkUpdate(ctx context.Context) (config.Update, error) {
	u := config.LoadUpdate(p.DB)
	u.LastCheck = time.Now().Unix()
	r, err := fetchRelease(ctx)
	if err != nil {
		p.DB.PutJSON(config.KeyUpdate, u)
		return u, err
	}
	u.Latest = r.Tag
	if len(r.Published) >= 10 {
		u.LatestDate = r.Published[:10]
	}
	u.Notes = nil
	for _, l := range strings.Split(r.Body, "\n") {
		l = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "-*"))
		if l != "" && !strings.HasPrefix(l, "#") {
			u.Notes = append(u.Notes, l)
		}
	}
	p.DB.PutJSON(config.KeyUpdate, u)
	return u, nil
}

// UpdateAvailable reports a newer release than the running one.
func (p *Panel) UpdateAvailable() (string, bool) {
	u := config.LoadUpdate(p.DB)
	return u.Latest, u.Latest != "" && newer(u.Latest, version.Version)
}

// applyUpdate backs up, downloads the release binary for this machine, checks its SHA-256,
// replaces the running binary and restarts. step reports progress.
func (p *Panel) applyUpdate(ctx context.Context, step func(string)) error {
	r, err := fetchRelease(ctx)
	if err != nil {
		return err
	}
	if !newer(r.Tag, version.Version) {
		return errors.New("already on the newest version")
	}
	step("backup")
	bf, err := os.Create(p.Dir + "/" + BackupName(false))
	if err != nil {
		return err
	}
	err = p.WriteBackup(bf, "")
	bf.Close()
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	step("download")
	want := "dns-ui-linux-" + runtime.GOARCH
	var url, sumURL string
	for _, a := range r.Assets {
		if a.Name == want {
			url = a.URL
		}
		if a.Name == want+".sha256" || a.Name == "sha256sums.txt" {
			sumURL = a.URL
		}
	}
	if url == "" {
		return fmt.Errorf("the release has no %s", want)
	}
	if sumURL == "" {
		return errors.New("the release has no sha256sums.txt, so the download cannot be checked")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tmp := exe + ".new"
	h := sha256.New()
	if err := download(ctx, url, tmp, h); err != nil {
		return err
	}
	step("verify")
	if sumURL != "" {
		sums, err := downloadBytes(ctx, sumURL)
		if err != nil {
			os.Remove(tmp)
			return err
		}
		got := hex.EncodeToString(h.Sum(nil))
		ok := false
		for _, l := range strings.Split(string(sums), "\n") {
			f := strings.Fields(l)
			if len(f) >= 1 && f[0] == got && (len(f) == 1 || strings.HasSuffix(f[len(f)-1], want)) {
				ok = true
			}
		}
		if !ok {
			os.Remove(tmp)
			return errors.New("checksum mismatch, update stopped")
		}
	}
	if out, err := exec.Command(tmp, "version").CombinedOutput(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("the new binary does not run: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmp, exe); err != nil {
		return err
	}
	p.DB.Audit(store.AuditEntry{Kind: "system", Event: "Panel updated", Details: version.Version + " to " + r.Tag})
	step("restart")
	p.requestRestart() // the nodes follow on their own (nodeupdate.go)
	return nil
}

func download(ctx context.Context, url, path string, h io.Writer) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download: %s", resp.Status)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func downloadBytes(ctx context.Context, url string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// binarySum is the SHA-256 of this version's binary for a CPU type: this program's own, or the
// one in the release's sha256sums.txt (fetched with the certificate checked).
func binarySum(ctx context.Context, arch string) (string, error) {
	if arch == runtime.GOARCH {
		return exeSum()
	}
	sums, err := downloadBytes(ctx, releaseDownloads+version.Version+"/sha256sums.txt")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.TrimPrefix(f[1], "*") == "dns-ui-linux-"+arch && len(f[0]) == 64 {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("release %s has no checksum for dns-ui-linux-%s", version.Version, arch)
}
