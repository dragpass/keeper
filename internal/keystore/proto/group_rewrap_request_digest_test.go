package proto

import "testing"

func TestGroupRewrapRequestDigestBindsExactMemberAndBatchInputs(t *testing.T) {
	memberDigest := func(r DEKRewrapForMemberRequest) [32]byte {
		digest, err := GroupRewrapMemberRequestDigest(r)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	batchDigest := func(r DEKUnwrapAndRewrapForManyRequest) [32]byte {
		digest, err := GroupRewrapManyRequestDigest(r)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	member := DEKRewrapForMemberRequest{
		WrappedForMeB64: "c291cmNl", WrappingAlg: wrapLabel, OtherPublicKey: "key-a",
		OwnerAccountID: "owner", OtherAccountID: "recipient",
		GrantContext: &GrantContext{Policy: GrantPolicyLegacy, OrgID: "org", GroupID: "group", DekVersion: 2},
	}
	wantMember := memberDigest(member)
	for _, changed := range []DEKRewrapForMemberRequest{
		func() DEKRewrapForMemberRequest { r := member; r.WrappedForMeB64 = "b3RoZXI="; return r }(),
		func() DEKRewrapForMemberRequest { r := member; r.WrappingAlg = envelopeLabel; return r }(),
		func() DEKRewrapForMemberRequest { r := member; r.OtherPublicKey = "key-b"; return r }(),
		func() DEKRewrapForMemberRequest { r := member; r.OtherEncryptionPublicKey = "key-e"; return r }(),
		func() DEKRewrapForMemberRequest { r := member; r.OtherEncryptionKeySignature = "c2ln"; return r }(),
		func() DEKRewrapForMemberRequest { r := member; r.OtherAccountID = "other"; return r }(),
		func() DEKRewrapForMemberRequest {
			r := member
			r.RotationStatements = []KeyRotationStatement{{AccountID: "other"}}
			return r
		}(),
		func() DEKRewrapForMemberRequest {
			r := member
			c := *r.GrantContext
			c.DekVersion++
			r.GrantContext = &c
			return r
		}(),
	} {
		if memberDigest(changed) == wantMember {
			t.Fatal("changed member request kept its digest")
		}
	}
	batch := DEKUnwrapAndRewrapForManyRequest{
		WrappedForMeB64: member.WrappedForMeB64,
		WrappingAlg:     wrapLabel,
		OwnerAccountID:  "owner", GrantContext: member.GrantContext,
		Recipients: []DEKRewrapRecipient{{AccountID: "first", PublicKey: "key-a"}, {AccountID: "second", PublicKey: "key-b"}},
	}
	wantBatch := batchDigest(batch)
	relabelled := batch
	relabelled.WrappingAlg = envelopeLabel
	if batchDigest(relabelled) == wantBatch {
		t.Fatal("another wrap label kept the batch digest")
	}
	batch.Recipients[1].PublicKey = "key-c"
	if batchDigest(batch) == wantBatch {
		t.Fatal("later recipient change kept batch digest")
	}
	batch.Recipients[1].PublicKey = "key-b"
	batch.Recipients[1].EncryptionPublicKey = "key-e"
	if batchDigest(batch) == wantBatch {
		t.Fatal("later recipient's encryption key change kept batch digest")
	}
}
