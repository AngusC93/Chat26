package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/user"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/storage"
)

// adminCmd is the break-glass command line: it works on the database
// directly, so it needs only what the service itself needs (the bootstrap
// file and database credentials) and works while the server is down, the
// identity provider is unreachable, or a bad configuration stops startup.
// Every change is audited with the local user who ran it. It is off unless
// [break_glass] enabled = true in the bootstrap file.
func adminCmd(ctx context.Context, boot *config.Bootstrap, store *storage.ConfigStore, sessions *storage.AdminSessionStore, args []string) error {
	if !boot.BreakGlass.Enabled {
		return errors.New("admin: emergency access is disabled; set enabled = true under [break_glass] in the bootstrap file to use it")
	}
	usage := errors.New("admin: expected login, versions or rollback")
	if len(args) == 0 {
		return usage
	}
	who := localUser()
	switch args[0] {
	case "login":
		fs := flag.NewFlagSet("admin login", flag.ContinueOnError)
		role := fs.String("role", "admin", "console role: viewer, operator or admin")
		valid := fs.Duration("valid", 15*time.Minute, "how long the link can be used (once)")
		session := fs.Duration("session", time.Hour, "how long the console session lasts (at most 4h)")
		reason := fs.String("reason", "", "why emergency access is needed (required; recorded in the audit log)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*reason) == "" {
			return errors.New("admin login: -reason is required")
		}
		switch *role {
		case "viewer", "operator", "admin":
		default:
			return fmt.Errorf("admin login: unknown role %q", *role)
		}
		if *valid <= 0 || *valid > 24*time.Hour || *session <= 0 || *session > 4*time.Hour {
			return errors.New("admin login: -valid must be at most 24h and -session at most 4h")
		}
		b := make([]byte, 32)
		rand.Read(b)
		code := base64.RawURLEncoding.EncodeToString(b)
		err := sessions.IssueBreakGlass(ctx, code, storage.BreakGlassCode{Role: *role, Reason: *reason, IssuedBy: who,
			SessionTTL: *session, Expires: time.Now().Add(*valid)})
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "One-time %s sign-in, usable for %s. Open %s/auth/break-glass in a browser that can reach the admin listener and enter this code:\n", *role, *valid, consoleURL(boot))
		fmt.Println(code)
		return nil

	case "versions":
		fs := flag.NewFlagSet("admin versions", flag.ContinueOnError)
		n := fs.Int("n", 20, "how many versions to list")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		vs, err := store.List(ctx, *n, 0)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "VERSION\tCREATED\tBY\tCOMMENT\t")
		for _, v := range vs {
			mark := ""
			if v.Active {
				mark = " *"
			}
			fmt.Fprintf(tw, "%d%s\t%s\t%s\t%s\t\n", v.ID, mark, v.CreatedAt.Local().Format("2006-01-02 15:04"), versionAuthor(v), v.Comment)
		}
		return tw.Flush()

	case "rollback":
		fs := flag.NewFlagSet("admin rollback", flag.ContinueOnError)
		to := fs.Int64("to", 0, "the version to restore (see admin versions)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *to <= 0 {
			return errors.New("admin rollback: -to VERSION is required")
		}
		active, _, err := store.Active(ctx)
		if err != nil {
			return err
		}
		v, err := store.Rollback(ctx, *to, active, storage.Actor{Subject: "break-glass", Name: who})
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Restored version %d as version %d; a running server applies it now.\n", *to, v)
		return nil
	}
	return usage
}

func versionAuthor(v storage.VersionInfo) string {
	if v.AuthorName != "" {
		return v.AuthorName
	}
	return v.Author
}

// localUser names who ran the command, for the audit log.
func localUser() string {
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if h, err := os.Hostname(); err == nil {
		name += "@" + h
	}
	return name
}

// consoleURL is where browsers reach the admin console: the origin of the
// OIDC redirect URL, or the admin listener.
func consoleURL(boot *config.Bootstrap) string {
	if u, err := url.Parse(boot.Admin.OIDC.RedirectURL); err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	host, port, err := net.SplitHostPort(boot.Admin.Listen)
	if err != nil {
		return "https://" + boot.Admin.Listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	if p, _ := strconv.Atoi(port); p == 443 {
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}
