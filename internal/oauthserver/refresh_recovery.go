package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"

	"github.com/jackc/pgx/v5"
	"github.com/ory/fosite"
)

type refreshRecoveryKey struct{}

type RefreshRecovery struct {
	AttemptID string
	Response  []byte
	Request   fosite.Requester
}

func WithRefreshRecovery(ctx context.Context, recovery *RefreshRecovery) context.Context {
	return context.WithValue(ctx, refreshRecoveryKey{}, recovery)
}

func (s *Store) LockRefreshCredential(ctx context.Context, signature string) error {
	_, err := s.executor(ctx).Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
		"oauth-refresh:"+s.ApplicationID.String()+":"+signature)
	return err
}

func (s *Store) refreshAttemptDigest(attemptID, clientID string, form url.Values) []byte {
	// Bind recovery to the full credential and scope/resource request, not just
	// the signature used as the session lookup key.
	binding := url.Values{"attempt": {attemptID}, "client": {clientID}}
	for _, key := range []string{"refresh_token", "scope", "resource", "audience"} {
		binding[key] = form[key]
	}
	return s.Vault.Digest("oauth-refresh-attempt:" + binding.Encode())
}

func (s *Store) recoverRefresh(ctx context.Context, recovery *RefreshRecovery, original fosite.Requester, caller fosite.AccessRequester, signature string) error {
	digest := s.refreshAttemptDigest(recovery.AttemptID, caller.GetClient().GetID(), caller.GetRequestForm())
	var sealed string
	var successor []byte
	err := s.executor(ctx).QueryRow(ctx, `SELECT refresh_result_ciphertext,refresh_successor_digest FROM oauth_sessions
WHERE application_id=$1 AND kind='refresh' AND signature_digest=$2
AND refresh_attempt_digest=$3 AND refresh_result_until>now()`,
		s.ApplicationID, s.Vault.Digest(signature), digest).Scan(&sealed, &successor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var live bool
	err = s.executor(ctx).QueryRow(ctx, `SELECT active FROM oauth_sessions
WHERE application_id=$1 AND request_id=$2 AND kind='refresh' AND signature_digest=$3 AND expires_at>now() FOR UPDATE`,
		s.ApplicationID, original.GetID(), successor).Scan(&live)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !live {
		// The same attempt must not revoke a newer successor. Returning the
		// spent credential would also be unsafe for the caller.
		return fosite.ErrNotFound
	}
	if err != nil {
		return err
	}
	recovery.Response, err = s.Vault.Decrypt(sealed, "oauth-refresh:"+s.ApplicationID.String()+":"+original.GetID())
	if err != nil {
		return err
	}
	recovery.Request = original
	// Stop the normal reuse path before it can revoke the family. The HTTP
	// handler will only use the response on the authenticated recovery path.
	return fosite.ErrNotFound
}

func (s *Store) SaveRefreshRecovery(ctx context.Context, attemptID string, request fosite.AccessRequester, oldSignature, successorSignature string, response fosite.AccessResponder) error {
	payload, err := json.Marshal(response.ToMap())
	if err != nil {
		return err
	}
	sealed, err := s.Vault.Encrypt(payload, "oauth-refresh:"+s.ApplicationID.String()+":"+request.GetID())
	if err != nil {
		return err
	}
	result, err := s.executor(ctx).Exec(ctx, `UPDATE oauth_sessions SET refresh_attempt_digest=$1,
refresh_result_ciphertext=$2,refresh_result_until=now()+interval '30 seconds',refresh_successor_digest=$3
WHERE application_id=$4 AND signature_digest=$5 AND kind='refresh' AND request_id=$6 AND NOT active`,
		s.refreshAttemptDigest(attemptID, request.GetClient().GetID(), request.GetRequestForm()), sealed,
		s.Vault.Digest(successorSignature), s.ApplicationID, s.Vault.Digest(oldSignature), request.GetID())
	if err == nil && result.RowsAffected() != 1 {
		err = errors.New("OAuth refresh result does not match the consumed credential")
	}
	return err
}
