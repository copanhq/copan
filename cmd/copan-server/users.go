// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/jackc/pgx/v5"
	"golang.org/x/term"

	"github.com/copanhq/copan/internal/server/auth"
	"github.com/copanhq/copan/internal/server/db"
)

const userUsage = `Usage:
  copan-server user add --email EMAIL [--name NAME] [--role admin|viewer] [--password-stdin]
  copan-server user list
  copan-server user passwd --email EMAIL [--password-stdin]
  copan-server user role --email EMAIL --role admin|viewer
  copan-server user disable|enable|remove --email EMAIL

Without --password-stdin the password is asked for on the terminal (not echoed).
`

func cmdUser(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, userUsage)
		return errors.New("user: missing subcommand")
	}
	sub, rest := args[0], args[1:]
	flags := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	flags.SetOutput(stderr)
	email := flags.String("email", "", "user email (login)")
	name := flags.String("name", "", "display name")
	role := flags.String("role", auth.RoleViewer, "admin or viewer")
	fromStdin := flags.Bool("password-stdin", false, "read the password from stdin")
	if err := flags.Parse(rest); err != nil {
		return err
	}
	_, pool, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	q := db.New(pool)

	if sub == "list" {
		users, err := q.ListUsers(ctx)
		if err != nil {
			return err
		}
		if len(users) == 0 {
			fmt.Fprintln(stdout, "no users yet: copan-server user add --email you@company.tm --role admin")
			return nil
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "EMAIL\tNAME\tROLE\tDISABLED\tLAST LOGIN (UTC)")
		for _, u := range users {
			last := "never"
			if u.LastLoginAt != nil {
				last = u.LastLoginAt.UTC().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\n", u.Email, u.Name, u.Role, u.Disabled, last)
		}
		return tw.Flush()
	}

	addr := auth.NormalizeEmail(*email)
	if !strings.Contains(addr, "@") {
		return fmt.Errorf("user %s: --email is required", sub)
	}
	if *role != auth.RoleAdmin && *role != auth.RoleViewer {
		return errors.New("--role must be admin or viewer")
	}
	find := func() (db.User, error) {
		u, err := q.UserByEmail(ctx, addr)
		if errors.Is(err, pgx.ErrNoRows) {
			return u, fmt.Errorf("no user %s", addr)
		}
		return u, err
	}

	switch sub {
	case "add":
		pw, err := readPassword(stdin, stderr, *fromStdin, true)
		if err != nil {
			return err
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		u, err := q.CreateUser(ctx, db.CreateUserParams{Email: addr, Name: strings.TrimSpace(*name), PasswordHash: hash, Role: *role})
		if err != nil {
			return fmt.Errorf("user add: %w", err)
		}
		fmt.Fprintf(stdout, "added %s (%s)\n", u.Email, u.Role)
		return nil

	case "passwd":
		u, err := find()
		if err != nil {
			return err
		}
		pw, err := readPassword(stdin, stderr, *fromStdin, true)
		if err != nil {
			return err
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		if _, err := q.SetUserPassword(ctx, db.SetUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "password changed for %s\n", u.Email)
		return nil

	case "role":
		u, err := find()
		if err != nil {
			return err
		}
		if u.Role == auth.RoleAdmin && *role != auth.RoleAdmin {
			if err := keepAnAdmin(ctx, q); err != nil {
				return err
			}
		}
		if _, err := q.SetUserRole(ctx, db.SetUserRoleParams{ID: u.ID, Role: *role}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s is now %s\n", u.Email, *role)
		return nil

	case "disable", "enable", "remove":
		u, err := find()
		if err != nil {
			return err
		}
		if sub != "enable" && u.Role == auth.RoleAdmin && !u.Disabled {
			if err := keepAnAdmin(ctx, q); err != nil {
				return err
			}
		}
		switch sub {
		case "remove":
			_, err = q.DeleteUser(ctx, u.ID)
		default:
			_, err = q.SetUserDisabled(ctx, db.SetUserDisabledParams{ID: u.ID, Disabled: sub == "disable"})
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: %sd\n", u.Email, strings.TrimSuffix(sub, "e"))
		return nil
	}
	fmt.Fprint(stderr, userUsage)
	return fmt.Errorf("user: unknown subcommand %q", sub)
}

// keepAnAdmin refuses to remove the last working admin: nobody could manage the server.
func keepAnAdmin(ctx context.Context, q *db.Queries) error {
	n, err := q.CountActiveAdmins(ctx)
	if err != nil {
		return err
	}
	if n <= 1 {
		return errors.New("refusing: this is the last active admin (add another admin first)")
	}
	return nil
}

func readPassword(stdin io.Reader, stderr io.Writer, fromStdin, confirm bool) (string, error) {
	if f, ok := stdin.(*os.File); ok && !fromStdin && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, "Password: ")
		pw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		if confirm {
			fmt.Fprint(stderr, "Again: ")
			again, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return "", err
			}
			if string(again) != string(pw) {
				return "", errors.New("passwords don't match")
			}
		}
		return string(pw), nil
	}
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
