// Package verifier provides APIs for verifying authorization credentials and presentations.
// It supports proof verification with DID resolution and additional validation checks.
// The package provides:
//   - Verify: A function for verifying VC-JWT credentials and extracting issuer, holder, and permissions
//   - VerifyPresentation: A function for verifying VP-JWT presentations and extracting holder and embedded VC tokens
//   - Verification options: Configurable options for proof verification, expiration checks, schema checks, and resolvers
package verifier

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pilacorp/go-auth-sdk/auth/model"

	"github.com/pilacorp/go-auth-sdk/auth/policy"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// VerifyOpt configures verification options for credential verification.
// Options can be combined to enable different verification checks.
type VerifyOpt func(*verifyOptions)

// verifyOptions holds configuration for credential verification.
// It wraps verification options from go-credential-sdk and auth SDK specific options.
type verifyOptions struct {
	// Verification options from go-credential-sdk
	didBaseURL            string
	verificationMethodKey string
	isVerifyProof         bool
	isCheckExpiration     bool
	leeway                time.Duration
	isCheckRevocation     bool
	isValidateSchema      bool
	schemaLoader          vc.SchemaLoaderFunc
	resolver              verificationmethod.ResolverProvider

	// Auth SDK specific options
	isVerifyPermissions bool
	specification       *policy.Specification
	schemaID            string
}

func (o *verifyOptions) validate() error {
	// check if didBaseURL is a valid URL
	if o.didBaseURL != "" {
		parsedURL, err := url.Parse(o.didBaseURL)
		if err != nil {
			return fmt.Errorf("didBaseURL is not a valid URL: %w", err)
		}
		// Check that URL has a valid scheme (http or https)
		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			return fmt.Errorf("didBaseURL must have http or https scheme, got: %s", parsedURL.Scheme)
		}
		// Check that URL has a host
		if parsedURL.Host == "" {
			return fmt.Errorf("didBaseURL must have a host")
		}
	}

	return nil
}

// WithDIDBaseURL sets the DID base URL for credential verification.
// This URL is used to resolve DID documents for proof verification.
// If not set, defaults to "https://api.ndadid.vn/api/v1/did".
func WithDIDBaseURL(baseURL string) VerifyOpt {
	return func(o *verifyOptions) {
		o.didBaseURL = baseURL
	}
}

// WithVerificationMethodKey sets the verification method key used for proof verification.
// The key identifies which verification method in the DID document to use.
// Defaults to "key-1" if not specified.
func WithVerificationMethodKey(key string) VerifyOpt {
	return func(o *verifyOptions) {
		o.verificationMethodKey = key
	}
}

// WithVerifyProof enables proof/signature verification.
// When enabled, the credential's cryptographic proof is verified against
// the issuer's public key from their DID document.
func WithVerifyProof() VerifyOpt {
	return func(o *verifyOptions) {
		o.isVerifyProof = true
	}
}

// WithCheckExpiration enables expiration check.
// When enabled, verifies that the credential is within its validity period
// (validFrom <= current time <= validUntil).
func WithCheckExpiration() VerifyOpt {
	return func(o *verifyOptions) {
		o.isCheckExpiration = true
	}
}

// WithLeeway tolerates clock skew between the issuer and this verifier: the
// validFrom/validUntil and JWT nbf/exp checks are widened by d on both sides.
// It only loosens checks that are already on, such as WithCheckExpiration.
// Zero, the default, compares exactly; a negative d counts as zero. Keep d to
// the skew you expect, usually seconds: an expired credential stays usable
// for that long.
func WithLeeway(d time.Duration) VerifyOpt {
	return func(o *verifyOptions) {
		o.leeway = d
	}
}

// WithCheckRevocation enables revocation check (optional).
// When enabled, checks the credential's revocation status using the
// credentialStatus field. This requires network access to the status registry.
func WithCheckRevocation() VerifyOpt {
	return func(o *verifyOptions) {
		o.isCheckRevocation = true
	}
}

// WithSchemaValidation enables schema validation.
// When enabled, validates the credential against its declared schema
// using the credentialSchema field. The schema type must be one
// go-credential-sdk validates: JsonSchema (which the builder writes),
// JsonSchemaValidator2018, or no type, which is validated as a JSON Schema.
// A credential declaring another type is refused, since the credential SDK
// skips a type it does not understand.
func WithSchemaValidation() VerifyOpt {
	return func(o *verifyOptions) {
		o.isValidateSchema = true
	}
}

// WithVerifyPermissions enables permission validation.
// When enabled, validates that the permissions list extracted from the credential
// is well-formed according to the policy specification.
// Defaults to true if not specified.
func WithVerifyPermissions() VerifyOpt {
	return func(o *verifyOptions) {
		o.isVerifyPermissions = true
	}
}

// WithSpecification sets the policy specification for permission validation.
// If not specified, DefaultSpecification() is used.
func WithSpecification(spec policy.Specification) VerifyOpt {
	return func(o *verifyOptions) {
		o.specification = &spec
	}
}

// WithVerifySchemaID expects the credential's schema ID to equal the given value.
func WithVerifySchemaID(schemaID string) VerifyOpt {
	return func(o *verifyOptions) {
		o.schemaID = schemaID
	}
}

// WithSchemaLoader sets the function to load a credential schema JSON by ID.
// If not specified, the default schema loader will be used.
func WithSchemaLoader(loader vc.SchemaLoaderFunc) VerifyOpt {
	return func(o *verifyOptions) {
		o.schemaLoader = loader
	}
}

// WithResolver sets the resolver provider used for proof verification.
// You can create StaticResolver (pass public key) or Resolver (pass DIDUrl) or any other resolver
// that implements verificationmethod.ResolverProvider interface.
func WithResolver(resolver verificationmethod.ResolverProvider) VerifyOpt {
	return func(o *verifyOptions) {
		o.resolver = resolver
	}
}

// VCVerify is the main entry point for credential verification.
// It performs a comprehensive verification of a Verifiable Credential including:
//   - Parsing the credential (supports both JWT and JSON-LD formats)
//   - Validating the credential structure (required VC fields)
//   - Verifying proof/signature (if WithVerifyProof is enabled)
//   - Checking expiration (if WithCheckExpiration is enabled)
//   - Validating schema (if WithSchemaValidation is enabled)
//   - Checking revocation status (if WithCheckRevocation is enabled)
//   - Validating embedded permissions (if WithVerifyPermissions is enabled, defaults to true)
//
// The function returns a normalized VerifyResult containing the issuer DID,
// holder DID, and extracted permissions, or an error if verification fails.
//
// Example usage:
//
//	result, err := VCVerify(credentialBytes,
//		WithVerifyProof(),
//		WithCheckExpiration(),
//		WithDIDBaseURL("https://api.example.com/did"),
//	)
//	if err != nil {
//		// Handle verification error
//	}
//	// Use result.IssuerDID, result.HolderDID, result.Permissions
func VCVerify(ctx context.Context, credential []byte, opts ...VerifyOpt) (*model.VCVerifyResult, error) {
	if len(credential) == 0 {
		return nil, fmt.Errorf("credential is empty")
	}

	verifyOpts, err := getVerifyOptions(opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to get verify options: %w", err)
	}

	// Convert auth SDK options to credential SDK options
	credOpts := buildCredentialOptions(verifyOpts)

	// Parse credential using go-credential-sdk
	cred, err := vc.ParseCredential(credential, credOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to parse credential: %w", err)
	}

	// Get credential contents (JSON without proof)
	credData, err := cred.GetContents()
	if err != nil {
		return nil, fmt.Errorf("failed to get credential contents: %w", err)
	}

	// Extract issuer, holder, schema, and permissions
	fields, err := extractCredentialData(credData)
	if err != nil {
		return nil, fmt.Errorf("failed to extract credential data: %w", err)
	}

	if verifyOpts.isValidateSchema {
		if err := requireValidatedSchemaType(fields.schemaType); err != nil {
			return nil, err
		}
	}

	// Verify schema ID if expected
	if verifyOpts.schemaID != "" {
		if fields.schemaID != verifyOpts.schemaID {
			return nil, fmt.Errorf("credential schema ID does not match expected value")
		}
	}

	// Verify permissions if enabled
	if verifyOpts.isVerifyPermissions {
		if err := policy.ValidateStatements(fields.permissions, *verifyOpts.specification); err != nil {
			return nil, fmt.Errorf("permissions validation failed: %w", err)
		}
	}

	return &model.VCVerifyResult{
		IssuerDID:   fields.issuerDID,
		HolderDID:   fields.holderDID,
		Permissions: fields.permissions,
	}, nil
}

// requireValidatedSchemaType refuses a credentialSchema type that
// go-credential-sdk does not validate. That SDK skips such a schema, as
// VC-JOSE-COSE §5.4 requires, so under WithSchemaValidation a credential
// declaring one would pass with no schema checked. An absent or empty type is
// validated as a JSON Schema there, so it is accepted.
func requireValidatedSchemaType(schemaType string) error {
	switch schemaType {
	case "", "JsonSchema", "JsonSchemaValidator2018":
		return nil
	}
	return fmt.Errorf("credentialSchema.type is not validated by go-credential-sdk: issue the credential with type JsonSchema")
}

// credentialFields holds what verification reads from the credential contents.
type credentialFields struct {
	issuerDID   string
	holderDID   string
	schemaID    string
	schemaType  string
	permissions []policy.Statement
}

// extractCredentialData extracts the issuer DID (issuer), the holder DID
// (credentialSubject.id), the schema id and type (credentialSchema), and the
// permissions (credentialSubject.permissions, an optional list of Statement
// objects; empty when absent).
//
// Returns an error if the credential data is malformed or required fields are missing.
func extractCredentialData(credData []byte) (credentialFields, error) {
	if err := refuseCaseVariantMembers(credData); err != nil {
		return credentialFields{}, err
	}

	var cred model.CredentialData
	if err := json.Unmarshal(credData, &cred); err != nil {
		return credentialFields{}, fmt.Errorf("failed to unmarshal credential: %w", err)
	}

	if cred.Issuer == "" {
		return credentialFields{}, fmt.Errorf("issuer must be a non-empty string")
	}
	if cred.CredentialSubject.ID == "" {
		return credentialFields{}, fmt.Errorf("credentialSubject.id must be a non-empty string")
	}
	if cred.CredentialSchema.ID == "" {
		return credentialFields{}, fmt.Errorf("credentialSchema.id must be a non-empty string")
	}

	fields := credentialFields{
		issuerDID:   cred.Issuer,
		holderDID:   cred.CredentialSubject.ID,
		schemaID:    cred.CredentialSchema.ID,
		schemaType:  cred.CredentialSchema.Type,
		permissions: []policy.Statement{},
	}
	if len(cred.CredentialSubject.Permissions) == 0 {
		return fields, nil
	}
	if err := json.Unmarshal(cred.CredentialSubject.Permissions, &fields.permissions); err != nil {
		return credentialFields{}, fmt.Errorf("failed to unmarshal permissions: %w", err)
	}
	return fields, nil
}

// refuseCaseVariantMembers refuses a member whose name matches one that
// extractCredentialData reads only up to letter case. encoding/json matches
// names case-insensitively, Unicode folds included ("permiſſions"), and keeps
// the last match, while go-credential-sdk validates the exact member. A
// credential carrying both would have its schema checked on one member and
// its login data read from the other. The names mirror the json tags of
// model.CredentialData and policy.Statement.
func refuseCaseVariantMembers(credData []byte) error {
	var doc map[string]any
	if err := json.Unmarshal(credData, &doc); err != nil {
		return fmt.Errorf("failed to unmarshal credential: %w", err)
	}
	if err := exactMembers(doc, "credential", "issuer", "credentialSchema", "credentialSubject"); err != nil {
		return err
	}
	if schema, ok := doc["credentialSchema"].(map[string]any); ok {
		if err := exactMembers(schema, "credentialSchema", "id", "type"); err != nil {
			return err
		}
	}
	subject, ok := doc["credentialSubject"].(map[string]any)
	if !ok {
		return nil
	}
	if err := exactMembers(subject, "credentialSubject", "id", "permissions"); err != nil {
		return err
	}
	statements, _ := subject["permissions"].([]any)
	for _, s := range statements {
		if statement, ok := s.(map[string]any); ok {
			if err := exactMembers(statement, "credentialSubject.permissions", "effect", "actions", "resources", "conditions"); err != nil {
				return err
			}
		}
	}
	return nil
}

// exactMembers returns an error when obj has a member that differs from one of
// names only in letter case. The member is not echoed: it is attacker input.
func exactMembers(obj map[string]any, where string, names ...string) error {
	for key := range obj {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return fmt.Errorf("%s has a member that differs from %q only in letter case", where, name)
			}
		}
	}
	return nil
}

// buildCredentialOptions converts auth SDK verification options to credential SDK options.
// It maps the auth SDK's verifyOptions to the corresponding go-credential-sdk
// CredentialOpt functions, enabling seamless integration between the two SDKs.
//
// Only enabled options are included in the returned slice, allowing the credential
// SDK to perform only the requested verifications.
func buildCredentialOptions(opts *verifyOptions) []vc.CredentialOpt {
	var credOpts []vc.CredentialOpt

	if opts.didBaseURL != "" {
		credOpts = append(credOpts, vc.WithBaseURL(opts.didBaseURL))
	}

	if opts.verificationMethodKey != "" {
		credOpts = append(credOpts, vc.WithVerificationMethodKey(opts.verificationMethodKey))
	}

	if opts.isValidateSchema {
		credOpts = append(credOpts, vc.WithSchemaValidation())
	}

	if opts.schemaLoader != nil {
		credOpts = append(credOpts, vc.WithSchemaLoader(opts.schemaLoader))
	}

	if opts.resolver != nil {
		credOpts = append(credOpts, vc.WithResolver(opts.resolver))
	}

	if opts.isVerifyProof {
		credOpts = append(credOpts, vc.WithVerifyProof())
	}

	if opts.isCheckExpiration {
		credOpts = append(credOpts, vc.WithCheckExpiration())
	}

	if opts.leeway > 0 {
		credOpts = append(credOpts, vc.WithLeeway(opts.leeway))
	}

	if opts.isCheckRevocation {
		credOpts = append(credOpts, vc.WithCheckRevocation())
	}

	return credOpts
}

// getVerifyOptions returns the verification options with defaults applied.
// It processes all provided options and returns a configured verifyOptions struct.
func getVerifyOptions(opts ...VerifyOpt) (*verifyOptions, error) {
	defaultSpec := policy.DefaultSpecification()
	options := &verifyOptions{
		didBaseURL:            "https://api.ndadid.vn/api/v1/did",
		verificationMethodKey: "key-1",
		isVerifyProof:         false,
		isCheckExpiration:     false,
		isCheckRevocation:     false,
		isValidateSchema:      false,
		isVerifyPermissions:   true,
		schemaLoader:          nil,
		resolver:              nil,
		specification:         &defaultSpec,
		schemaID:              "",
	}

	for _, opt := range opts {
		if opt != nil {
			opt(options)
		}
	}

	err := options.validate()
	if err != nil {
		return nil, fmt.Errorf("invalid verification options: %w", err)
	}

	return options, nil
}
