// Command udns is the UDNS panel and node in one binary.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/node"
	"github.com/UDPING/UDNS/internal/panel"
	"github.com/UDPING/UDNS/internal/store"
	"github.com/UDPING/UDNS/internal/version"
	"golang.org/x/sys/unix"
)

func dataDir() string {
	if d := os.Getenv("UDNS_DIR"); d != "" {
		return d
	}
	return "/etc/udns"
}

// usage is all a person needs: the menu. The other commands (run, version, uri, setting,
// node join) are for systemd and the installers.
func usage() {
	fmt.Println("UDNS " + version.Version + "\n\nRun udns as root to open the menu.")
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		menu()
		return
	}
	var err error
	switch args[0] {
	case "run":
		err = run()
	case "version", "-v", "--version":
		fmt.Printf("udns %s", version.Version)
		if version.Commit != "" {
			fmt.Printf(" (%s, built %s)", version.Commit, version.Built)
		}
		fmt.Println()
	case "uri":
		err = printURI()
	case "setting", "settings":
		err = setting(args[1:])
	case "node":
		if len(args) >= 2 && args[1] == "join" {
			// the token comes in UDNS_JOIN (node.sh), or as the next argument
			token, rest := os.Getenv("UDNS_JOIN"), args[2:]
			if token == "" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
				token, rest = rest[0], rest[1:]
			}
			fs := flag.NewFlagSet("join", flag.ExitOnError)
			port := fs.Int("port", 0, "node API port")
			insecure := fs.Bool("insecure", false, "skip the CA fingerprint check")
			fs.Parse(rest)
			if token == "" {
				usage()
				os.Exit(2)
			}
			var st *node.State
			st, err = node.Join(dataDir(), token, *port, *insecure)
			if err == nil {
				fmt.Printf("Joined the panel as %s (node API on port %d).\n", st.Name, st.Port)
			}
		} else {
			usage()
		}
	case "menu":
		menu()
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := dataDir()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if node.IsJoined(dir) {
		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		return node.Run(ctx, dir, log)
	}
	if err := panel.ApplyStagedRestore(dir); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	p, err := panel.Open(dir)
	if err != nil {
		return err
	}
	defer p.Close()
	if p.DB.AdminCount() == 0 {
		// first start without the installer: a random login, printed once to the journal
		user, pass := store.RandomAlnum(10), store.RandomAlnum(16)
		p.DB.SetAdmin(user, pass)
		gen := config.LoadGeneral(p.DB)
		if gen.Path == "/" {
			gen.Path = "/" + store.RandomAlnum(12) + "/"
			p.DB.PutJSON(config.KeyGeneral, gen)
		}
		fmt.Fprintf(os.Stderr, "First start. Username: %s  Password: %s  Path: %s\n", user, pass, gen.Path)
	}
	restart := false
	rctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-p.RestartRequested():
			restart = true
			cancel()
		case <-rctx.Done():
		}
	}()
	err = p.Run(rctx)
	cancel()
	if restart {
		p.Close()
		time.Sleep(300 * time.Millisecond)
		os.Exit(3) // systemd starts us again
	}
	return err
}

func openDB() (*store.DB, error) {
	dir := dataDir()
	if node.IsJoined(dir) {
		return nil, errors.New("this server is a node: its settings live on the panel")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(filepath.Join(dir, "udns.db"))
}

func setting(args []string) error {
	fs := flag.NewFlagSet("setting", flag.ExitOnError)
	user := fs.String("username", "", "admin username")
	pass := fs.String("password", "", "admin password (or UDNS_PASSWORD, which ps does not show)")
	port := fs.Int("port", 0, "panel port")
	path := fs.String("path", "", "panel path, like /secret/")
	reset2fa := fs.Bool("reset-2fa", false, "turn two-factor sign-in off")
	domain := fs.String("domain", "", "panel address for SSL and node links: a domain or an IP address")
	sslMethod := fs.String("ssl", "", "none, or http for Let's Encrypt (a certificate is asked for once the panel runs)")
	email := fs.String("email", "", "email for Let's Encrypt (optional)")
	show := fs.Bool("show", false, "print the current settings")
	fs.Parse(args)
	if *pass == "" {
		*pass = os.Getenv("UDNS_PASSWORD")
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if *user != "" || *pass != "" {
		a, err := db.FirstAdmin()
		u, pw := *user, *pass
		if err == nil {
			if u == "" {
				u = a.Username
			}
			if pw == "" {
				return errors.New("give --password too")
			}
		} else if u == "" || pw == "" {
			return errors.New("give --username and --password")
		}
		if err := db.SetAdmin(u, pw); err != nil {
			return err
		}
		fmt.Println("Sign-in changed.")
	}
	gen := config.LoadGeneral(db)
	if *port != 0 {
		if *port < 1 || *port > 65535 {
			return errors.New("the port must be between 1 and 65535")
		}
		gen.Port = *port
	}
	if *path != "" {
		p := *path
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		if !config.ValidPath(p) {
			return errors.New("the path may only have letters, digits and . _ ~ - /")
		}
		gen.Path = p
	}
	if *domain != "" {
		d := strings.ToLower(strings.TrimSpace(*domain))
		if !config.ValidHost(d) {
			return errors.New("the address must be a domain like panel.example.com or an IP address")
		}
		gen.Domain = d
	}
	if *port != 0 || *path != "" || *domain != "" {
		if err := db.PutJSON(config.KeyGeneral, gen); err != nil {
			return err
		}
		fmt.Println("Panel address changed. Restart to apply: systemctl restart udns")
	}
	if *sslMethod != "" || *email != "" {
		ssl := config.LoadSSL(db)
		switch *sslMethod {
		case "":
		case "none", "http":
			ssl.Method = *sslMethod
		default:
			return errors.New("--ssl is none or http")
		}
		if *email != "" {
			ssl.Email = strings.TrimSpace(*email)
		}
		if ssl.Method == "http" && gen.Domain == "" {
			return errors.New("Let's Encrypt needs the panel address: give --domain too")
		}
		if err := db.PutJSON(config.KeySSL, ssl); err != nil {
			return err
		}
		fmt.Println("SSL changed.")
	}
	if *reset2fa {
		a, err := db.FirstAdmin()
		if err != nil {
			return err
		}
		a.TOTPSecret = ""
		db.UpdateAdmin(a)
		fmt.Println("Two-factor sign-in is off.")
	}
	if *show {
		a, _ := db.FirstAdmin()
		name := ""
		if a != nil {
			name = a.Username
		}
		fmt.Printf("Username: %s\nPort: %d\nPath: %s\nDomain: %s\nSSL: %s\n", name, gen.Port, gen.Path, gen.Domain, config.LoadSSL(db).Method)
	}
	return nil
}

func panelURI(db *store.DB) string {
	gen := config.LoadGeneral(db)
	ssl := config.LoadSSL(db)
	scheme := "http"
	if ssl.Method != "none" && ssl.Method != "" {
		// https only once there is a certificate: Let's Encrypt may not have answered yet
		if _, err := tls.LoadX509KeyPair(ssl.CertPath, ssl.KeyPath); err == nil {
			scheme = "https"
		}
	}
	host := gen.Domain
	if host == "" {
		host, _ = panel.PublicAddrs()
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), gen.Path)
}

func printURI() error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	fmt.Println(panelURI(db))
	return nil
}

// ---- menu (pacman style, like build.sh and install.sh) ----

var color = os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout)

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func paint(code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func msg(format string, a ...any) {
	fmt.Printf("%s %s\n", paint("1;34", "::"), paint("1", fmt.Sprintf(format, a...)))
}

func errorf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", paint("1;31", "error:"), fmt.Sprintf(format, a...))
}

func label(name, value string) {
	fmt.Printf("%s %s\n", paint("1", fmt.Sprintf("%-10s", name)), value)
}

type prompter struct{ r *bufio.Reader }

// ask reads one answer; it is "" at the end of input, which every question takes as its default.
func (p prompter) ask(q string) string {
	fmt.Print(q)
	s, _ := p.r.ReadString('\n')
	return strings.TrimSpace(s)
}

// secret reads an answer without showing it when stdin is a terminal.
func (p prompter) secret(q string) string {
	fmt.Print(q)
	fd := int(os.Stdin.Fd())
	if old, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		hidden := *old
		hidden.Lflag &^= unix.ECHO
		unix.IoctlSetTermios(fd, unix.TCSETS, &hidden)
		// Ctrl-C must not leave the terminal without echo
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP)
		done := make(chan struct{})
		go func() {
			select {
			case <-sig:
				unix.IoctlSetTermios(fd, unix.TCSETS, old)
				fmt.Println()
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() {
			close(done)
			signal.Stop(sig)
			unix.IoctlSetTermios(fd, unix.TCSETS, old)
		}()
	}
	s, _ := p.r.ReadString('\n')
	fmt.Println()
	return strings.TrimRight(s, "\r\n")
}

// yesNo asks a [Y/n] question, or [y/N] when def is false.
func (p prompter) yesNo(q string, def bool) bool {
	hint := "[Y/n]"
	if !def {
		hint = "[y/N]"
	}
	switch strings.ToLower(p.ask(paint("1;34", "::") + " " + paint("1", q+" "+hint) + " ")) {
	case "":
		return def
	case "y", "yes":
		return true
	}
	return false
}

// quietRun runs a command quietly and returns its output as the error when it fails.
func quietRun(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return errors.New(s)
		}
		return err
	}
	return nil
}

type menuItem struct {
	key, text string
	panel     bool // only on a panel, not on a node
}

var menuItems = []menuItem{
	{"1", "Show the panel address and username", true},
	{"2", "Change the username and password", true},
	{"3", "Change the panel port", true},
	{"4", "Change the panel path", true},
	{"5", "Turn two-factor sign-in off", true},
	{"6", "Restart", false},
	{"7", "Stop", false},
	{"8", "Show the log", false},
	{"9", "Uninstall", false},
	{"0", "Exit", false},
}

func menu() {
	if os.Geteuid() != 0 && os.Getenv("UDNS_DIR") == "" {
		errorf("run udns as root")
		os.Exit(1)
	}
	p := prompter{bufio.NewReader(os.Stdin)}
	for {
		isNode := node.IsJoined(dataDir())
		role := "panel"
		if isNode {
			role = "node"
		}
		out, _ := exec.Command("systemctl", "is-active", "udns").Output()
		state := strings.TrimSpace(string(out))
		if state == "" {
			state = "unknown"
		}
		fmt.Println()
		msg("UDNS %s (%s, %s)", version.Version, role, state)
		valid := map[string]bool{}
		for _, it := range menuItems {
			if it.panel && isNode {
				continue
			}
			valid[it.key] = true
			fmt.Printf("   %s) %s\n", it.key, it.text)
		}
		fmt.Println()
		c := p.ask("Enter a number (default=0): ")
		if c == "" {
			c = "0"
		}
		if !valid[c] {
			errorf("invalid value: %s", c)
			continue
		}
		if c == "0" {
			return
		}
		fmt.Println()
		var err error
		switch c {
		case "1":
			err = showAddress()
		case "2":
			err = changeSignIn(p)
		case "3":
			err = changePort(p)
		case "4":
			err = changePath(p)
		case "5":
			err = resetTwoFactor(p)
		case "6":
			msg("Restarting UDNS...")
			err = quietRun("systemctl", "restart", "udns")
		case "7":
			if p.yesNo("Stop UDNS? It stops answering DNS until a restart.", true) {
				msg("Stopping UDNS...")
				err = quietRun("systemctl", "stop", "udns")
			}
		case "8":
			sh("journalctl", "-u", "udns", "-n", "100", "--no-pager")
		case "9":
			dir := dataDir()
			if !looksLikeData(dir) {
				errorf("%s does not look like UDNS's data folder, so it is not removed", dir)
				break
			}
			if p.yesNo("Remove UDNS and all its data in "+dir+"?", false) {
				uninstall(dir)
				return
			}
		}
		if err != nil {
			errorf("%v", err)
		}
	}
}

func sh(name string, args ...string) {
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Run()
}

func showAddress() error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	label("Panel:", panelURI(db))
	if a, err := db.FirstAdmin(); err == nil {
		label("Username:", a.Username)
	}
	label("Password:", "stored hashed, change it with 2")
	return nil
}

func changeSignIn(p prompter) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	cur := ""
	if a, err := db.FirstAdmin(); err == nil {
		cur = a.Username
	}
	db.Close()
	q := "Enter a username: "
	if cur != "" {
		q = "Enter a new username (default=" + cur + "): "
	}
	user := p.ask(q)
	if user == "" {
		user = cur
	}
	if user == "" || strings.ContainsAny(user, " \t") {
		return errors.New("the username cannot be empty or have spaces")
	}
	for {
		pass := p.secret("Enter a new password (8 characters or more): ")
		if pass == "" {
			fmt.Println("Nothing changed.")
			return nil
		}
		if err := store.PasswordOK(pass); err != nil {
			errorf("%v", err)
			continue
		}
		if p.secret("Enter the password again: ") != pass {
			errorf("the passwords do not match")
			continue
		}
		return setting([]string{"--username", user, "--password", pass})
	}
}

// saveGeneral changes the panel settings, then restarts UDNS and shows the new address.
func saveGeneral(change func(*config.General)) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	gen := config.LoadGeneral(db)
	change(&gen)
	err = db.PutJSON(config.KeyGeneral, gen)
	db.Close()
	if err != nil {
		return err
	}
	msg("Restarting UDNS...")
	if err := quietRun("systemctl", "restart", "udns"); err != nil {
		return err
	}
	return showAddress()
}

func changePort(p prompter) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	cur := config.LoadGeneral(db).Port
	db.Close()
	for {
		a := p.ask(fmt.Sprintf("Enter the panel port (default=%d): ", cur))
		n, err := strconv.Atoi(a)
		if a == "" || n == cur {
			fmt.Println("Nothing changed.")
			return nil
		}
		if err != nil || n < 1 || n > 65535 {
			errorf("invalid port: %s", a)
			continue
		}
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(n))
		if err != nil {
			errorf("port %d is in use", n)
			continue
		}
		ln.Close()
		return saveGeneral(func(g *config.General) { g.Port = n })
	}
}

func changePath(p prompter) error {
	for {
		a := p.ask("Enter the panel path, like /secret/ (default=random): ")
		if a == "" {
			a = "/" + store.RandomAlnum(12) + "/"
		}
		if !strings.HasPrefix(a, "/") {
			a = "/" + a
		}
		if !strings.HasSuffix(a, "/") {
			a += "/"
		}
		if !config.ValidPath(a) {
			errorf("use letters, digits and . _ ~ - / only")
			continue
		}
		return saveGeneral(func(g *config.General) { g.Path = a })
	}
}

func resetTwoFactor(p prompter) error {
	if !p.yesNo("Turn two-factor sign-in off?", true) {
		return nil
	}
	return setting([]string{"--reset-2fa"})
}

// looksLikeData reports whether dir is UDNS's data folder, which uninstall deletes whole.
func looksLikeData(dir string) bool {
	if filepath.Clean(dir) == "/etc/udns" {
		return true
	}
	for _, f := range []string{"udns.db", "node/node.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return true
		}
	}
	return false
}

func uninstall(dir string) {
	msg("Removing UDNS...")
	var failed []string
	note := func(what string, err error) {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = append(failed, what+": "+err.Error())
		}
	}
	fmt.Println("(1/4) Stopping the service...")
	quietRun("systemctl", "disable", "--now", "udns")
	fmt.Println("(2/4) Removing the systemd service...")
	note("service", os.Remove("/etc/systemd/system/udns.service"))
	quietRun("systemctl", "daemon-reload")
	fmt.Println("(3/4) Removing the nftables rules...")
	quietRun("nft", "delete", "table", "ip", "udns")
	fmt.Println("(4/4) Deleting " + dir + " and the binary...")
	note(dir, os.RemoveAll(dir))
	bins := []string{"/usr/local/bin/udns", "/usr/local/bin/udns.new"}
	if exe, err := os.Executable(); err == nil {
		bins = append(bins, exe)
	}
	for _, b := range bins {
		note(b, os.Remove(b))
	}
	if len(failed) > 0 {
		for _, f := range failed {
			errorf("%s", f)
		}
		return
	}
	fmt.Println("UDNS is removed.")
}
