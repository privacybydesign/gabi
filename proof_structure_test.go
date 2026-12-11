// Copyright 2016 Maarten Everts. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package gabi

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/privacybydesign/gabi/big"
	"github.com/privacybydesign/gabi/gabikeys"
	"github.com/privacybydesign/gabi/internal/common"
	"github.com/privacybydesign/gabi/rangeproof"
)

// This file contains regression tests for the proof structure checks fixing
// findings A and B of the security review of 2026-12-11.
//
// Finding A: if a ProofD has an attribute index in both its ADisclosed and its
// AResponses maps, then the prover can move c times the difference between the
// real and the disclosed value into the response, disclosing arbitrary values
// (including the metadata attribute that determines the credential type) from
// an honestly obtained credential while the verification equation still holds.
//
// Finding B: a ProofU may only carry MUserResponses for the issuer's random
// blind attribute indices; entries at any other index shift issuer-signed
// attribute values, yielding a genuinely signed credential with
// attacker-chosen values and credential type.

// structureTestCredential issues an honest credential over testAttributes1,
// returning it together with the context and nonce used in its session.
func structureTestCredential(t *testing.T) (*Credential, *big.Int, *big.Int) {
	context, err := common.RandomBigInt(testPubK.Params.Lh)
	require.NoError(t, err)
	nonce1, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	nonce2, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	secret, err := common.RandomBigInt(testPubK.Params.Lm)
	require.NoError(t, err)

	builder, err := NewCredentialBuilder(testPubK, context, secret, nonce2, nil, nil)
	require.NoError(t, err)
	commitMsg, err := builder.CommitToSecretAndProve(nonce1)
	require.NoError(t, err)
	issuer := NewIssuer(testPrivK, testPubK, context)
	sigMsg, err := issuer.IssueSignature(commitMsg.U, testAttributes1, nil, nonce2, nil)
	require.NoError(t, err)

	cred, err := builder.ConstructCredential(sigMsg, testAttributes1)
	require.NoError(t, err)
	return cred, context, nonce1
}

// TestProofDDisclosureForgeryRejected reproduces finding A and checks that the
// forged proof is rejected by the structural checks.
func TestProofDDisclosureForgeryRejected(t *testing.T) {
	cred, context, nonce1 := structureTestCredential(t)

	// Honest disclosure of attribute indices 1 and 2 verifies.
	honest, err := cred.CreateDisclosureProof([]int{1, 2}, nil, false, context, nonce1)
	require.NoError(t, err)
	assert.True(t, honest.Verify(testPubK, context, nonce1, false))

	// Forged disclosure of attribute index 2: disclose only index 1, then move
	// index 2 into both maps, replacing its value and adjusting its response
	// so that all response sizes stay within their bounds. Before the fix this
	// proof would verify and disclose the forged value.
	var forged *ProofD
	for range 20 {
		proof, err := cred.CreateDisclosureProof([]int{1}, nil, false, context, nonce1)
		require.NoError(t, err)
		forgedValue := new(big.Int).SetBytes([]byte("forged"))
		response := new(big.Int).Set(proof.AResponses[2]) // honest response rand_2 + c*m_2
		response.Sub(response, new(big.Int).Mul(proof.C, forgedValue))
		maximum := new(big.Int).Lsh(big.NewInt(1), cred.Pk.Params.LmCommit+1)
		if response.Sign() < 0 || response.Cmp(maximum) >= 0 {
			continue // out of size bounds; retry with fresh randomizers
		}
		proof.AResponses[2] = response
		proof.ADisclosed[2] = forgedValue
		forged = proof
		break
	}
	require.NotNil(t, forged, "could not construct an in-size forged proof")

	assert.False(t, forged.Verify(testPubK, context, nonce1, false),
		"a disclosed and hidden attribute index must not both be present")
	_, err = forged.ChallengeContribution(testPubK)
	assert.ErrorIs(t, err, ErrInvalidProofStructure)
}

// TestProofDStructureRejectsMalformedProofs checks that malformed ProofDs are
// rejected instead of crashing or verifying.
func TestProofDStructureRejectsMalformedProofs(t *testing.T) {
	cred, context, nonce1 := structureTestCredential(t)
	base, err := cred.CreateDisclosureProof([]int{1, 2}, nil, false, context, nonce1)
	require.NoError(t, err)
	require.True(t, base.Verify(testPubK, context, nonce1, false))

	clone := func() *ProofD {
		proof := &ProofD{
			C: base.C, A: base.A, EResponse: base.EResponse, VResponse: base.VResponse,
			AResponses: make(map[int]*big.Int, len(base.AResponses)),
			ADisclosed: make(map[int]*big.Int, len(base.ADisclosed)),
		}
		for k, v := range base.AResponses {
			proof.AResponses[k] = v
		}
		for k, v := range base.ADisclosed {
			proof.ADisclosed[k] = v
		}
		return proof
	}

	// An index present in both maps (finding A, without the size gymnastics).
	overlap := clone()
	overlap.ADisclosed[3] = new(big.Int).SetBytes([]byte("forged")) // 3 is hidden in the base proof
	assert.False(t, overlap.Verify(testPubK, context, nonce1, false))

	// A gap in the covered attribute indices.
	gap := clone()
	delete(gap.AResponses, 3)
	assert.False(t, gap.Verify(testPubK, context, nonce1, false))

	// An out-of-range index: this used to panic in reconstructZ.
	outOfRange := clone()
	outOfRange.AResponses[len(testPubK.R)] = big.NewInt(1)
	require.NotPanics(t, func() { outOfRange.Verify(testPubK, context, nonce1, false) })
	assert.False(t, outOfRange.Verify(testPubK, context, nonce1, false))

	// A negative index: this used to panic in reconstructZ.
	negative := clone()
	negative.AResponses[-1] = big.NewInt(1)
	require.NotPanics(t, func() { negative.Verify(testPubK, context, nonce1, false) })
	assert.False(t, negative.Verify(testPubK, context, nonce1, false))

	// A nil response: this used to panic in correctResponseSizes.
	nilResponse := clone()
	nilResponse.AResponses[3] = nil
	require.NotPanics(t, func() { nilResponse.Verify(testPubK, context, nonce1, false) })
	assert.False(t, nilResponse.Verify(testPubK, context, nonce1, false))

	// A nil disclosed value: this used to panic in reconstructZ.
	nilAttribute := clone()
	nilAttribute.ADisclosed[2] = nil
	require.NotPanics(t, func() { nilAttribute.Verify(testPubK, context, nonce1, false) })
	assert.False(t, nilAttribute.Verify(testPubK, context, nonce1, false))

	// The secret key (index 0) must not be disclosed.
	secretKey := clone()
	secretKey.ADisclosed[0] = big.NewInt(1)
	delete(secretKey.AResponses, 0)
	assert.False(t, secretKey.Verify(testPubK, context, nonce1, false))

	// A missing challenge: this used to panic in reconstructZ.
	nilChallenge := clone()
	nilChallenge.C = nil
	require.NotPanics(t, func() { nilChallenge.Verify(testPubK, context, nonce1, false) })
	assert.False(t, nilChallenge.Verify(testPubK, context, nonce1, false))

	// Range proofs prove properties of hidden attributes: a range proof on a
	// disclosed index is rejected (honest builders already refuse to make one).
	rangeProof := clone()
	rangeProof.RangeProofs = map[int][]*rangeproof.Proof{1: {}}
	require.NotPanics(t, func() { rangeProof.Verify(testPubK, context, nonce1, false) })
	assert.False(t, rangeProof.Verify(testPubK, context, nonce1, false))
}

// TestProofUUserResponseIndices checks the blind-set-aware verification
// against honest proofs with and without random blind attributes.
func TestProofUUserResponseIndices(t *testing.T) {
	context, err := common.RandomBigInt(testPubK.Params.Lh)
	require.NoError(t, err)
	nonce1, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	nonce2, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	secret, err := common.RandomBigInt(testPubK.Params.Lm)
	require.NoError(t, err)

	// Honest issuance without random blind attributes.
	builder, err := NewCredentialBuilder(testPubK, context, secret, nonce2, nil, nil)
	require.NoError(t, err)
	msg, err := builder.CommitToSecretAndProve(nonce1)
	require.NoError(t, err)
	proofU := msg.Proofs[0].(*ProofU)
	assert.True(t, proofU.Verify(testPubK, context, nonce1))
	assert.True(t, proofU.VerifyWithChallengeAndBlind(testPubK, proofU.C, nil),
		"honest issuance without random blind attributes has no user responses")
	assert.False(t, proofU.VerifyWithChallengeAndBlind(testPubK, proofU.C, []int{2}),
		"user responses must match the expected random blind attributes exactly")

	// Honest issuance with random blind attribute index 2.
	blindBuilder, err := NewCredentialBuilder(testPubK, context, secret, nonce2, nil, []int{2})
	require.NoError(t, err)
	blindMsg, err := blindBuilder.CommitToSecretAndProve(nonce1)
	require.NoError(t, err)
	blindProofU := blindMsg.Proofs[0].(*ProofU)
	assert.True(t, blindProofU.Verify(testPubK, context, nonce1))
	assert.True(t, blindProofU.VerifyWithChallengeAndBlind(testPubK, blindProofU.C, []int{2}))
	assert.False(t, blindProofU.VerifyWithChallengeAndBlind(testPubK, blindProofU.C, nil))
	assert.False(t, blindProofU.VerifyWithChallengeAndBlind(testPubK, blindProofU.C, []int{2, 3}))
}

// TestProofUStructureRejectsMalformedProofs checks that malformed ProofUs are
// rejected instead of crashing or verifying.
func TestProofUStructureRejectsMalformedProofs(t *testing.T) {
	context, err := common.RandomBigInt(testPubK.Params.Lh)
	require.NoError(t, err)
	nonce1, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	nonce2, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	secret, err := common.RandomBigInt(testPubK.Params.Lm)
	require.NoError(t, err)

	builder, err := NewCredentialBuilder(testPubK, context, secret, nonce2, nil, []int{2})
	require.NoError(t, err)
	msg, err := builder.CommitToSecretAndProve(nonce1)
	require.NoError(t, err)
	base := msg.Proofs[0].(*ProofU)
	require.True(t, base.Verify(testPubK, context, nonce1))

	clone := func() *ProofU {
		proof := &ProofU{
			U: base.U, C: base.C, VPrimeResponse: base.VPrimeResponse, SResponse: base.SResponse,
			MUserResponses: make(map[int]*big.Int, len(base.MUserResponses)),
		}
		for k, v := range base.MUserResponses {
			proof.MUserResponses[k] = v
		}
		return proof
	}

	// The secret key (index 0) is not a random blind attribute.
	secretKey := clone()
	secretKey.MUserResponses[0] = big.NewInt(1)
	require.NotPanics(t, func() { secretKey.Verify(testPubK, context, nonce1) })
	assert.False(t, secretKey.Verify(testPubK, context, nonce1))

	// An out-of-range index: this used to panic in reconstructUcommit.
	outOfRange := clone()
	outOfRange.MUserResponses[len(testPubK.R)] = big.NewInt(1)
	require.NotPanics(t, func() { outOfRange.Verify(testPubK, context, nonce1) })
	assert.False(t, outOfRange.Verify(testPubK, context, nonce1))

	// A negative index.
	negative := clone()
	negative.MUserResponses[-1] = big.NewInt(1)
	require.NotPanics(t, func() { negative.Verify(testPubK, context, nonce1) })
	assert.False(t, negative.Verify(testPubK, context, nonce1))

	// A negative user response.
	negativeResponse := clone()
	negativeResponse.MUserResponses[3] = big.NewInt(-1)
	assert.False(t, negativeResponse.Verify(testPubK, context, nonce1))

	// An oversized user response.
	oversized := clone()
	oversized.MUserResponses[3] = new(big.Int).Lsh(big.NewInt(1), testPubK.Params.LmCommit+2)
	assert.False(t, oversized.Verify(testPubK, context, nonce1))

	// A nil response.
	nilResponse := clone()
	nilResponse.MUserResponses[3] = nil
	require.NotPanics(t, func() { nilResponse.Verify(testPubK, context, nonce1) })
	assert.False(t, nilResponse.Verify(testPubK, context, nonce1))

	// A missing challenge.
	nilChallenge := clone()
	nilChallenge.C = nil
	require.NotPanics(t, func() { nilChallenge.Verify(testPubK, context, nonce1) })
	assert.False(t, nilChallenge.Verify(testPubK, context, nonce1))
}

// forgingProofBuilder is a ProofBuilder that reproduces finding B: it commits,
// besides the secret key, to attacker-chosen values x_k at arbitrary attribute
// indices k (which the issuer does not treat as random blind attributes):
// U = S^v' * R_0^secret * prod R_k^x_k, with matching MUserResponses.
type forgingProofBuilder struct {
	pk           *gabikeys.PublicKey
	secret       *big.Int
	vPrime       *big.Int
	vPrimeCommit *big.Int
	u            *big.Int
	skRandomizer *big.Int
	mUser        map[int]*big.Int
	mUserCommit  map[int]*big.Int
}

func newForgingProofBuilder(t *testing.T, pk *gabikeys.PublicKey, secret *big.Int, mUser map[int]*big.Int) *forgingProofBuilder {
	mUserCommit := make(map[int]*big.Int, len(mUser))
	for i := range mUser {
		var err error
		mUserCommit[i], err = common.RandomBigInt(pk.Params.LmCommit)
		require.NoError(t, err)
	}
	vPrime, err := common.RandomBigInt(pk.Params.LvPrime)
	require.NoError(t, err)
	vPrimeCommit, err := common.RandomBigInt(pk.Params.LvPrimeCommit)
	require.NoError(t, err)

	u := new(big.Int).Exp(pk.S, vPrime, pk.N)
	u.Mul(u, new(big.Int).Exp(pk.R[0], secret, pk.N))
	for i, x := range mUser {
		base := new(big.Int).Exp(pk.R[i], new(big.Int).Abs(x), pk.N)
		if x.Sign() < 0 {
			base.ModInverse(base, pk.N)
		}
		u.Mul(u, base)
	}
	return &forgingProofBuilder{
		pk: pk, secret: secret, vPrime: vPrime, vPrimeCommit: vPrimeCommit,
		u: u.Mod(u, pk.N), mUser: mUser, mUserCommit: mUserCommit,
	}
}

func (b *forgingProofBuilder) Commit(randomizers map[string]*big.Int) ([]*big.Int, error) {
	b.skRandomizer = randomizers["secretkey"]
	uCommit := new(big.Int).Exp(b.pk.S, b.vPrimeCommit, b.pk.N)
	uCommit.Mul(uCommit, new(big.Int).Exp(b.pk.R[0], b.skRandomizer, b.pk.N))
	for i, commit := range b.mUserCommit {
		uCommit.Mul(uCommit, new(big.Int).Exp(b.pk.R[i], commit, b.pk.N)).Mod(uCommit, b.pk.N)
	}
	return []*big.Int{b.u, uCommit.Mod(uCommit, b.pk.N)}, nil
}

func (b *forgingProofBuilder) CreateProof(challenge *big.Int) Proof {
	mUserResponses := make(map[int]*big.Int, len(b.mUser))
	for i, x := range b.mUser {
		mUserResponses[i] = new(big.Int).Add(b.mUserCommit[i], new(big.Int).Mul(challenge, x))
	}
	return &ProofU{
		U:              b.u,
		C:              challenge,
		VPrimeResponse: new(big.Int).Add(b.vPrimeCommit, new(big.Int).Mul(challenge, b.vPrime)),
		SResponse:      new(big.Int).Add(b.skRandomizer, new(big.Int).Mul(challenge, b.secret)),
		MUserResponses: mUserResponses,
	}
}

func (b *forgingProofBuilder) PublicKey() *gabikeys.PublicKey        { return b.pk }
func (b *forgingProofBuilder) SetProofPCommitment(*ProofPCommitment) {}

// TestProofUIssuanceForgeryRejected reproduces finding B: the malicious
// commitment passes standalone verification, so only the user-response index
// check can stop the issuer from signing attacker-chosen values.
func TestProofUIssuanceForgeryRejected(t *testing.T) {
	context, err := common.RandomBigInt(testPubK.Params.Lh)
	require.NoError(t, err)
	nonce1, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	nonce2, err := common.RandomBigInt(testPubK.Params.Lstatzk)
	require.NoError(t, err)
	secret, err := common.RandomBigInt(testPubK.Params.Lm)
	require.NoError(t, err)

	// The malicious wallet contributes values at indices 1 and 3, which the
	// issuer signs with its own attribute values (testAttributes1) at those
	// indices. (The values are small so that the forged responses stay within
	// the honest response size bounds, as a adapting attacker would ensure.)
	mUser := map[int]*big.Int{
		1: new(big.Int).SetBytes([]byte("evil")),
		3: new(big.Int).Neg(new(big.Int).SetBytes([]byte("bad"))),
	}
	b := newForgingProofBuilder(t, testPubK, secret, mUser)
	challenge, err := ProofBuilderList{b}.Challenge(context, nonce1, false)
	require.NoError(t, err)
	proofU := b.CreateProof(challenge).(*ProofU)

	// The forged proof is cryptographically consistent: standalone
	// verification cannot detect that the user has contributed values at
	// indices that are not random blind attributes. This is why issuers must
	// use VerifyWithBlinds (or ProofU.VerifyWithChallengeAndBlind) when
	// verifying issuance commitments.
	assert.True(t, proofU.Verify(testPubK, context, nonce1),
		"standalone ProofU verification is insufficient to detect finding B")

	// The blind-set-aware verification rejects the forged commitment: the
	// credential being issued has no random blind attributes, so the user
	// responses at indices 1 and 3 (finding B) must not be there.
	assert.False(t, proofU.VerifyWithChallengeAndBlind(testPubK, proofU.C, nil),
		"blind-set-aware verification must reject user responses at non-blind indices")
	assert.False(t, ProofList{proofU}.VerifyWithBlinds(
		[]*gabikeys.PublicKey{testPubK}, context, nonce1, false, nil, [][]int{nil}),
		"ProofList.VerifyWithBlinds must reject the forged commitment")

	// An honest commitment to the same credential does pass.
	builder, err := NewCredentialBuilder(testPubK, context, secret, nonce2, nil, nil)
	require.NoError(t, err)
	honestMsg, err := builder.CommitToSecretAndProve(nonce1)
	require.NoError(t, err)
	assert.True(t, ProofList(honestMsg.Proofs).VerifyWithBlinds(
		[]*gabikeys.PublicKey{testPubK}, context, nonce1, false, nil, [][]int{nil}),
		"an honest commitment without random blind attributes must verify")

	// Without that check the issuer would sign attacker-chosen attribute
	// values: complete the issuance and verify the resulting signature over
	// the shifted attributes.
	issuer := NewIssuer(testPrivK, testPubK, context)
	sigMsg, err := issuer.IssueSignature(b.u, testAttributes1, nil, nonce2, nil)
	require.NoError(t, err)
	ms := []*big.Int{secret}
	for i, attr := range testAttributes1 {
		value := new(big.Int).Set(attr)
		if x, ok := b.mUser[i+1]; ok {
			value.Add(value, x)
		}
		ms = append(ms, value)
	}
	signature := &CLSignature{
		A: sigMsg.Signature.A,
		E: sigMsg.Signature.E,
		V: new(big.Int).Add(sigMsg.Signature.V, b.vPrime),
	}
	assert.True(t, signature.Verify(testPubK, ms),
		"the issuer's signature is valid over the attacker-chosen attribute values")
}
