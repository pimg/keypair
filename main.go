package main

import (
	"errors"
	"fmt"
	"keypair/csr"
	"keypair/keypair"
	"log/slog"
	"os"
	"strconv"
	"strings"

	sshkey "keypair/ssh"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/huh/spinner"
	"github.com/charmbracelet/lipgloss"
)

type KeyType string

const (
	TLS KeyType = "TLS"
	SSH KeyType = "SSH"
)

const (
	defaultPublicKeyFilename  = "pub.pem"
	defaultPrivateKeyFilename = "priv.key"
	defaultCSRFilename        = "csr.pem"
)

type config struct {
	KeyType            KeyType
	Curve              keypair.Curve
	PublicKeyFilename  string
	PrivateKeyFilename string

	// TLS
	WithCSR     bool
	CSRArgs     csr.CSRArgs
	CSRFilename string

	// SSH
	Comment           string
	Passphrase        string
	PassphraseConfirm string
	Fingerprint       string
	defaultSSHComment string
}

func main() {
	accessible, _ := strconv.ParseBool(os.Getenv("ACCESSIBLE"))
	confirm := false
	cfg := &config{defaultSSHComment: sshkey.DefaultComment()}

	err := runForm(accessible,
		step(huh.NewGroup(
			huh.NewNote().
				Title("Generate a Keypair").
				Description("Would you like to generate a new keypair\n\nWe only support EC keypairs"),

			huh.NewSelect[KeyType]().
				Title("Key type").
				Description("What kind of keypair would you like to generate").
				Options(
					huh.NewOption("TLS (PEM, optional CSR)", TLS),
					huh.NewOption("SSH (OpenSSH)", SSH),
				).
				Value(&cfg.KeyType),

			huh.NewSelect[keypair.Curve]().
				Options(huh.NewOptions(keypair.ED25519, keypair.P256, keypair.P384, keypair.P521)...).
				Title("Curve").
				Description("What curve would you like to use").
				Value(&cfg.Curve),
		), nil),

		// TLS
		step(huh.NewGroup(
			huh.NewInput().
				Title("Private key filename").
				Value(&cfg.PrivateKeyFilename).
				Description("What is the private key filename").
				Placeholder(defaultPrivateKeyFilename),

			huh.NewInput().
				Title("Public key filename").
				Value(&cfg.PublicKeyFilename).
				Description("What is the public key filename").
				Placeholder(defaultPublicKeyFilename),

			huh.NewConfirm().
				Title("CSR").
				Description("Do you want to generate a CSR?").
				Value(&cfg.WithCSR).
				Affirmative("Yes").
				Negative("No"),
		), func() bool { return cfg.KeyType != TLS }),

		step(huh.NewGroup(
			huh.NewNote().Title("Generating a CSR").Description("You are about to generate a CSR"),

			huh.NewInput().
				Title("CN").
				Value(&cfg.CSRArgs.CN).
				Description("Common Name").
				Placeholder("enter CN..."),

			huh.NewInput().
				Title("Email").
				Value(&cfg.CSRArgs.Email).
				Description("Email").
				Placeholder("enter email..."),

			huh.NewInput().
				Title("C").
				Value(&cfg.CSRArgs.Country).
				Description("Country").
				Placeholder("enter country..."),

			huh.NewInput().
				Title("S").
				Value(&cfg.CSRArgs.State).
				Description("State").
				Placeholder("enter state..."),

			huh.NewInput().
				Title("L").
				Value(&cfg.CSRArgs.Locality).
				Description("Locality").
				Placeholder("enter locality..."),

			huh.NewInput().
				Title("O").
				Value(&cfg.CSRArgs.Organization).
				Description("Organisation").
				Placeholder("enter organisation..."),

			huh.NewInput().
				Title("OU").
				Value(&cfg.CSRArgs.OU).
				Description("Organisation Unit").
				Placeholder("enter organisation unit..."),

			huh.NewInput().
				Title("CSR filename").
				Value(&cfg.CSRFilename).
				Description("What is the CSR filename").
				Placeholder(defaultCSRFilename),
		), func() bool { return cfg.KeyType != TLS || !cfg.WithCSR }),

		// SSH
		step(huh.NewGroup(
			huh.NewInput().
				Title("Private key filename").
				Value(&cfg.PrivateKeyFilename).
				Description("What is the private key filename").
				PlaceholderFunc(func() string { return sshkey.DefaultFilename(cfg.Curve) }, &cfg.Curve),

			huh.NewInput().
				Title("Public key filename").
				Value(&cfg.PublicKeyFilename).
				Description("What is the public key filename").
				PlaceholderFunc(func() string { return cfg.sshPrivateKeyFilename() + ".pub" }, cfg),

			huh.NewInput().
				Title("Comment").
				Value(&cfg.Comment).
				Description("Comment added to the key").
				Placeholder(cfg.defaultSSHComment),

			huh.NewInput().
				Title("Passphrase").
				Value(&cfg.Passphrase).
				Description("Leave empty for no passphrase").
				EchoMode(huh.EchoModePassword),

			huh.NewInput().
				Title("Confirm passphrase").
				Value(&cfg.PassphraseConfirm).
				EchoMode(huh.EchoModePassword).
				Validate(func(s string) error {
					if s != cfg.Passphrase {
						return errors.New("passphrases do not match")
					}
					return nil
				}),
		), func() bool { return cfg.KeyType != SSH }),

		step(huh.NewGroup(
			huh.NewConfirm().
				Title("Confirm").
				DescriptionFunc(cfg.confirmDescription, cfg).
				Value(&confirm).
				Affirmative("OK").
				Negative("Cancel"),
		), nil),
	)
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}

	if !confirm {
		fmt.Println("Operation cancelled")
		os.Exit(0)
	}

	cfg.applyDefaults()

	action := func() {
		switch cfg.KeyType {
		case SSH:
			err = generateSSH(cfg)
		default:
			err = generateTLS(cfg)
		}
	}

	_ = spinner.New().Title("Generating Keypair...").Accessible(accessible).Action(action).Run()
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}

	summary(cfg)
}

type formStep struct {
	group  *huh.Group
	hidden func() bool
}

func step(group *huh.Group, hidden func() bool) formStep {
	if hidden == nil {
		hidden = func() bool { return false }
	}
	group.WithHideFunc(hidden)

	return formStep{group: group, hidden: hidden}
}

// runForm runs all steps as a single form. huh's accessible mode ignores
// hidden groups, so in that mode every visible group runs as its own form,
// evaluated after the previous answers are known.
func runForm(accessible bool, steps ...formStep) error {
	if !accessible {
		groups := make([]*huh.Group, 0, len(steps))
		for _, s := range steps {
			groups = append(groups, s.group)
		}

		return huh.NewForm(groups...).Run()
	}

	for _, s := range steps {
		if s.hidden() {
			continue
		}
		if err := huh.NewForm(s.group).WithAccessible(true).Run(); err != nil {
			return err
		}
	}

	return nil
}

func defaultIfEmpty(value, defaultVal string) string {
	if value == "" {
		return defaultVal
	}

	return value
}

func (c *config) curve() keypair.Curve {
	if c.Curve == "" {
		return keypair.ED25519
	}

	return c.Curve
}

func (c *config) sshPrivateKeyFilename() string {
	return defaultIfEmpty(c.PrivateKeyFilename, sshkey.DefaultFilename(c.curve()))
}

func (c *config) privateKeyFilename() string {
	if c.KeyType == SSH {
		return c.sshPrivateKeyFilename()
	}

	return defaultIfEmpty(c.PrivateKeyFilename, defaultPrivateKeyFilename)
}

func (c *config) publicKeyFilename() string {
	if c.KeyType == SSH {
		return defaultIfEmpty(c.PublicKeyFilename, c.sshPrivateKeyFilename()+".pub")
	}

	return defaultIfEmpty(c.PublicKeyFilename, defaultPublicKeyFilename)
}

func (c *config) applyDefaults() {
	if c.KeyType == "" {
		c.KeyType = TLS
	}
	c.Curve = c.curve()
	c.PrivateKeyFilename = c.privateKeyFilename()
	c.PublicKeyFilename = c.publicKeyFilename()
	c.CSRFilename = defaultIfEmpty(c.CSRFilename, defaultCSRFilename)
	c.Comment = defaultIfEmpty(c.Comment, c.defaultSSHComment)
}

func (c *config) confirmDescription() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Generating %s keypair using:\nCurve: %s\nPrivate key: %s\nPublic key: %s",
		defaultIfEmpty(string(c.KeyType), string(TLS)), c.curve(), c.privateKeyFilename(), c.publicKeyFilename())

	if c.KeyType == SSH {
		fmt.Fprintf(&sb, "\nComment: %s\nPassphrase protected: %t",
			defaultIfEmpty(c.Comment, c.defaultSSHComment), c.Passphrase != "")
	} else if c.WithCSR {
		fmt.Fprintf(&sb, "\nCSR: %s", defaultIfEmpty(c.CSRFilename, defaultCSRFilename))
	}

	return sb.String()
}

func generateTLS(cfg *config) error {
	publicKey, privateKey, err := keypair.GenerateECKeyPair(keypair.ECOpts{Curve: cfg.Curve})
	if err != nil {
		return err
	}

	publicKeyBytes, privateKeyBytes, err := keypair.EncodeToPEM(publicKey, privateKey)
	if err != nil {
		return err
	}

	err = os.WriteFile(cfg.PublicKeyFilename, publicKeyBytes, 0o644)
	if err != nil {
		return err
	}

	err = os.WriteFile(cfg.PrivateKeyFilename, privateKeyBytes, 0o640)
	if err != nil {
		return err
	}

	if cfg.WithCSR {
		cfg.CSRArgs.Curve = cfg.Curve
		cfg.CSRArgs.PrivateKey = privateKey
		rawCSR, err := csr.GenerateCSR(cfg.CSRArgs)
		if err != nil {
			return err
		}

		err = os.WriteFile(cfg.CSRFilename, csr.EncodeToPEM(rawCSR), 0o644)
		if err != nil {
			return err
		}
	}

	return nil
}

func generateSSH(cfg *config) error {
	publicKey, privateKey, err := keypair.GenerateECKeyPair(keypair.ECOpts{Curve: cfg.Curve})
	if err != nil {
		return err
	}

	pubLine, privPem, err := sshkey.EncodeToOpenSSH(publicKey, privateKey, sshkey.Opts{
		Comment:    cfg.Comment,
		Passphrase: cfg.Passphrase,
	})
	if err != nil {
		return err
	}

	cfg.Fingerprint, err = sshkey.Fingerprint(publicKey)
	if err != nil {
		return err
	}

	// OpenSSH refuses private keys that are accessible by others than the owner.
	err = os.WriteFile(cfg.PrivateKeyFilename, privPem, 0o600)
	if err != nil {
		return err
	}

	return os.WriteFile(cfg.PublicKeyFilename, pubLine, 0o644)
}

func summary(cfg *config) {
	var sb strings.Builder

	keyword := func(s string) string {
		return lipgloss.NewStyle().Foreground(lipgloss.Color("212")).Render(s)
	}

	fmt.Fprintf(&sb, "Type: %s\nCurve: %s\n\nsaved to disk:\n  private_key: %s\n  public_key: %s\n",
		keyword(string(cfg.KeyType)), keyword(cfg.Curve.String()),
		keyword(cfg.PrivateKeyFilename), keyword(cfg.PublicKeyFilename))

	switch cfg.KeyType {
	case SSH:
		fmt.Fprintf(&sb, "\nComment: %s\nPassphrase: %t\nFingerprint:\n  %s\n",
			keyword(cfg.Comment), cfg.Passphrase != "", keyword(cfg.Fingerprint))
	default:
		fmt.Fprintf(&sb, "\nWith CSR: %t\n", cfg.WithCSR)
		if cfg.WithCSR {
			fmt.Fprintf(&sb, "  csr: %s\n", keyword(cfg.CSRFilename))
		}
	}

	fmt.Println(
		lipgloss.NewStyle().
			Width(60).
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("63")).
			Padding(1, 2).
			Render(sb.String()),
	)
}
