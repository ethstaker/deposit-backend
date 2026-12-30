package service

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/EthStaker/deposit-backend/beacon"
	"github.com/EthStaker/deposit-backend/service/test"
	"github.com/attestantio/go-eth2-client/api"
	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
)

const validPubkey = "0x222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222"
const validPubkey2 = "0x333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333"
const validPubkey3 = "0x444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444"
const validExecutionAddress = "0x1111111111111111111111111111111111111111"
const validExecutionAddress2 = "0x2222222222222222222222222222222222222222"

type testLogger struct {
	t *testing.T
}

func newTestLogger(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(&testLogger{t: t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (l *testLogger) Write(p []byte) (n int, err error) {
	if l.t.Context().Err() != nil {
		return
	}
	l.t.Log(string(p))
	return len(p), nil
}

var testMockBeacon *test.MockBeacon

func init() {
	pubkey, err := hex.DecodeString(validPubkey[2:])
	if err != nil {
		panic(err)
	}
	pubkey2, err := hex.DecodeString(validPubkey2[2:])
	if err != nil {
		panic(err)
	}
	pubkey3, err := hex.DecodeString(validPubkey3[2:])
	if err != nil {
		panic(err)
	}
	var withdrawalCreds [32]byte
	validExecutionAddressBytes, err := hex.DecodeString(validExecutionAddress[2:])
	if err != nil {
		panic(err)
	}
	copy(withdrawalCreds[12:], validExecutionAddressBytes)
	var withdrawalCreds2 [32]byte
	validExecutionAddressBytes2, err := hex.DecodeString(validExecutionAddress2[2:])
	if err != nil {
		panic(err)
	}
	copy(withdrawalCreds2[12:], validExecutionAddressBytes2)
	var executionAddress bellatrix.ExecutionAddress
	copy(executionAddress[:], validExecutionAddressBytes)
	var executionAddress2 bellatrix.ExecutionAddress
	copy(executionAddress2[:], validExecutionAddressBytes2)
	testMockBeacon = &test.MockBeacon{
		MockHead:           beacon.HeadInfo{Slot: 12800},
		MockForkOptimistic: true,
		MockFork: &phase0.Fork{
			PreviousVersion: phase0.Version{0x04, 0x00, 0x00, 0x00},
			CurrentVersion:  phase0.Version{0x05, 0x00, 0x00, 0x00},
			Epoch:           364032,
		},
		MockValidators: map[phase0.BLSPubKey]*apiv1.Validator{
			phase0.BLSPubKey(pubkey): {
				Index:   1,
				Balance: 1000000000000000000,
				Status:  apiv1.ValidatorStateActiveOngoing,
				Validator: &phase0.Validator{
					PublicKey:             phase0.BLSPubKey(pubkey),
					WithdrawalCredentials: withdrawalCreds[:],
				},
			},
			phase0.BLSPubKey(pubkey2): {
				Index:   2,
				Balance: 1000000000000000000,
				Status:  apiv1.ValidatorStateActiveOngoing,
				Validator: &phase0.Validator{
					PublicKey:             phase0.BLSPubKey(pubkey2),
					WithdrawalCredentials: withdrawalCreds[:],
				},
			},
			phase0.BLSPubKey(pubkey3): {
				Index:   3,
				Balance: 1000000000000000000,
				Status:  apiv1.ValidatorStateActiveOngoing,
				Validator: &phase0.Validator{
					PublicKey:             phase0.BLSPubKey(pubkey3),
					WithdrawalCredentials: withdrawalCreds2[:],
				},
			},
		},
		PendingConsolidations: []*electra.PendingConsolidation{
			{
				SourceIndex: 1,
				TargetIndex: 2,
			},
		},
		PendingDeposits: []*electra.PendingDeposit{
			{
				Pubkey:                phase0.BLSPubKey(pubkey),
				WithdrawalCredentials: withdrawalCreds[:],
			},
		},
		PendingPartialWithdrawals: []*electra.PendingPartialWithdrawal{
			{
				ValidatorIndex: 1,
			},
		},
		MockBuilders: map[phase0.BLSPubKey]*beacon.BuilderResponse{
			phase0.BLSPubKey(pubkey): {
				Index:  1,
				Status: "active",
				Builder: &gloas.Builder{
					PublicKey:        phase0.BLSPubKey(pubkey),
					ExecutionAddress: executionAddress,
				},
			},
			phase0.BLSPubKey(pubkey2): {
				Index:  2,
				Status: "active",
				Builder: &gloas.Builder{
					PublicKey:        phase0.BLSPubKey(pubkey2),
					ExecutionAddress: executionAddress,
				},
			},
			phase0.BLSPubKey(pubkey3): {
				Index:  3,
				Status: "active",
				Builder: &gloas.Builder{
					PublicKey:        phase0.BLSPubKey(pubkey3),
					ExecutionAddress: executionAddress2,
				},
			},
		},
		BuilderPendingPayments: []*gloas.BuilderPendingPayment{
			{
				Weight:        1,
				ProposerIndex: 1,
				Withdrawal: &gloas.BuilderPendingWithdrawal{
					BuilderIndex: 1,
				},
			},
			{
				Weight:        2,
				ProposerIndex: 2,
				Withdrawal: &gloas.BuilderPendingWithdrawal{
					BuilderIndex: 2,
				},
			},
		},
		BuilderPendingWithdrawals: []*gloas.BuilderPendingWithdrawal{
			{
				BuilderIndex: 1,
			},
		},
	}
}

func TestValidatorHandlerErrors(t *testing.T) {
	beacon := &test.MockBeacon{}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   beacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	// The server should be responsive
	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	// Missing public key should produce an error and 404
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validator/")
	if err != nil {
		t.Fatalf("Failed to get validator: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}

	// Missing the 0x prefix should produce an error and 400
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validator/0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatalf("Failed to get validator: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	// Invalid hex should produce an error and 400
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validator/0xgg")
	if err != nil {
		t.Fatalf("Failed to get validator: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	// Invalid length should produce an error and 400
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validator/0xaa")
	if err != nil {
		t.Fatalf("Failed to get validator: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	// Valid hex should 404 since there are no validators in the mock
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validator/" + validPubkey)
	if err != nil {
		t.Fatalf("Failed to get validator: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}
}

func TestValidatorHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	// The server should be responsive
	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	// The validator should be found
	path := "/api/v1/validator/" + validPubkey
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + path)
	if err != nil {
		t.Fatalf("Failed to get validator: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	body := readBody(t, resp)
	assertOpenAPIResponse(t, http.MethodGet, path, resp.StatusCode, body)

	// Make sure it can be parsed by attestantio's go-eth2-client
	var validator apiv1.Validator
	if err := json.Unmarshal(body, &validator); err != nil {
		t.Fatalf("Failed to decode validator: %v", err)
	}
	t.Logf("Round-tripped validator: %+v", validator)
}

func TestValidatorsHandlerErrors(t *testing.T) {
	beacon := &test.MockBeacon{}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   beacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	// The server should be responsive
	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	// Missing execution address should produce an error and 404
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validators/")
	if err != nil {
		t.Fatalf("Failed to get validators: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}

	// Missing the 0x prefix should produce an error and 400
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validators/0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatalf("Failed to get validators: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	// Invalid execution address should produce an error and 400
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validators/0xgg")
	if err != nil {
		t.Fatalf("Failed to get validators: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	// Invalid length should produce an error and 400
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validators/0xaa")
	if err != nil {
		t.Fatalf("Failed to get validators: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	// Valid execution address should 404 since there are no validators in the mock
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/validators/" + validExecutionAddress)
	if err != nil {
		t.Fatalf("Failed to get validators: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}
}

func TestValidatorsHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	// The server should be responsive
	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	// Query the validators by the execution address
	path := "/api/v1/validators/" + validExecutionAddress
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + path)
	if err != nil {
		t.Fatalf("Failed to get validators: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	body := readBody(t, resp)
	assertOpenAPIResponse(t, http.MethodGet, path, resp.StatusCode, body)

	// Parse the response
	var responseValidators beacon.ValidatorSummaries
	if err := json.Unmarshal(body, &responseValidators); err != nil {
		t.Fatalf("Failed to decode validators: %v", err)
	}

	t.Logf("Response validators: %+v", responseValidators)

	sort.Slice(responseValidators, func(i, j int) bool {
		return responseValidators[i].Validator.Index < responseValidators[j].Validator.Index
	})

	// Make sure the response is correct
	if len(responseValidators) != 2 {
		t.Fatalf("Expected 2 validators, got %d", len(responseValidators))
	}

	if len(responseValidators[0].PendingConsolidations) != 1 {
		t.Fatalf("Expected 1 pending consolidation, got %d", len(responseValidators[0].PendingConsolidations))
	}

	if len(responseValidators[0].PendingDeposits) != 1 {
		t.Fatalf("Expected 1 pending deposit, got %d", len(responseValidators[0].PendingDeposits))
	}

	if len(responseValidators[0].PendingPartialWithdrawals) != 1 {
		t.Fatalf("Expected 1 pending partial withdrawal, got %d", len(responseValidators[0].PendingPartialWithdrawals))
	}

	if len(responseValidators[1].PendingConsolidations) != 1 {
		t.Fatalf("Expected 1 pending consolidations, got %d", len(responseValidators[1].PendingConsolidations))
	}

	if len(responseValidators[1].PendingDeposits) != 0 {
		t.Fatalf("Expected 0 pending deposits, got %d", len(responseValidators[1].PendingDeposits))
	}

	if len(responseValidators[1].PendingPartialWithdrawals) != 0 {
		t.Fatalf("Expected 0 pending partial withdrawals, got %d", len(responseValidators[1].PendingPartialWithdrawals))
	}
}

func TestBuilderHandlerErrors(t *testing.T) {
	beacon := &test.MockBeacon{}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   beacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builder/")
	if err != nil {
		t.Fatalf("Failed to get builder: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builder/0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatalf("Failed to get builder: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builder/0xgg")
	if err != nil {
		t.Fatalf("Failed to get builder: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builder/0xaa")
	if err != nil {
		t.Fatalf("Failed to get builder: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builder/" + validPubkey)
	if err != nil {
		t.Fatalf("Failed to get builder: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}
}

func TestBuilderHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	path := "/api/v1/builder/" + validPubkey
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + path)
	if err != nil {
		t.Fatalf("Failed to get builder: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	body := readBody(t, resp)
	assertOpenAPIResponse(t, http.MethodGet, path, resp.StatusCode, body)

	var builder beacon.BuilderResponse
	if err := json.Unmarshal(body, &builder); err != nil {
		t.Fatalf("Failed to decode builder: %v", err)
	}

	if builder.Index != 1 {
		t.Fatalf("Expected builder index 1, got %d", builder.Index)
	}
	if builder.Status != "active" {
		t.Fatalf("Expected builder status active, got %s", builder.Status)
	}
}

func TestBuildersHandlerErrors(t *testing.T) {
	beacon := &test.MockBeacon{}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   beacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builders/")
	if err != nil {
		t.Fatalf("Failed to get builders: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builders/0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatalf("Failed to get builders: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builders/0xgg")
	if err != nil {
		t.Fatalf("Failed to get builders: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builders/0xaa")
	if err != nil {
		t.Fatalf("Failed to get builders: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("Expected status BadRequest, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/builders/" + validExecutionAddress)
	if err != nil {
		t.Fatalf("Failed to get builders: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}
}

func TestBuildersHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("Failed to get health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	path := "/api/v1/builders/" + validExecutionAddress
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + path)
	if err != nil {
		t.Fatalf("Failed to get builders: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	body := readBody(t, resp)
	assertOpenAPIResponse(t, http.MethodGet, path, resp.StatusCode, body)

	var responseBuilders beacon.BuilderSummaries
	if err := json.Unmarshal(body, &responseBuilders); err != nil {
		t.Fatalf("Failed to decode builders: %v", err)
	}

	sort.Slice(responseBuilders, func(i, j int) bool {
		return bytes.Compare(responseBuilders[i].Builder.Builder.PublicKey[:], responseBuilders[j].Builder.Builder.PublicKey[:]) < 0
	})

	if len(responseBuilders) != 2 {
		t.Fatalf("Expected 2 builders, got %d", len(responseBuilders))
	}

	if len(responseBuilders[0].PendingPayments) != 1 {
		t.Fatalf("Expected 1 pending payment, got %d", len(responseBuilders[0].PendingPayments))
	}

	if len(responseBuilders[0].PendingWithdrawals) != 1 {
		t.Fatalf("Expected 1 pending withdrawal, got %d", len(responseBuilders[0].PendingWithdrawals))
	}

	if len(responseBuilders[1].PendingPayments) != 1 {
		t.Fatalf("Expected 1 pending payment, got %d", len(responseBuilders[1].PendingPayments))
	}

	if len(responseBuilders[1].PendingWithdrawals) != 0 {
		t.Fatalf("Expected 0 pending withdrawals, got %d", len(responseBuilders[1].PendingWithdrawals))
	}
}

func TestAddressHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/address/0x3333333333333333333333333333333333333333")
	if err != nil {
		t.Fatalf("Failed to get address: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Expected status NotFound, got %d", resp.StatusCode)
	}

	path := "/api/v1/address/" + validExecutionAddress
	resp, err = http.Get("http://" + svc.Listener.Addr().String() + path)
	if err != nil {
		t.Fatalf("Failed to get address: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	body := readBody(t, resp)
	assertOpenAPIResponse(t, http.MethodGet, path, resp.StatusCode, body)

	var response struct {
		Builders   beacon.BuilderSummaries   `json:"builders"`
		Validators beacon.ValidatorSummaries `json:"validators"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("Failed to decode address response: %v", err)
	}

	if len(response.Builders) != 2 {
		t.Fatalf("Expected 2 builders, got %d", len(response.Builders))
	}
	if len(response.Validators) != 2 {
		t.Fatalf("Expected 2 validators, got %d", len(response.Validators))
	}
}

func TestHeadHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/api/v1/head")
	if err != nil {
		t.Fatalf("Failed to get head: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Expected status OK, got %d", resp.StatusCode)
	}

	var head beacon.HeadInfo
	if err := json.NewDecoder(resp.Body).Decode(&head); err != nil {
		t.Fatalf("Failed to decode head: %v", err)
	}

	if head.Slot != testMockBeacon.MockHead.Slot {
		t.Fatalf("Expected slot %d, got %d", testMockBeacon.MockHead.Slot, head.Slot)
	}
}

func TestForkHandler(t *testing.T) {
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   testMockBeacon,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	base := "http://" + svc.Listener.Addr().String() + "/api/v1/fork/"

	for _, stateID := range []string{"bogus", "-1", "0x1234", "head%20"} {
		resp, err := http.Get(base + stateID)
		if err != nil {
			t.Fatalf("Failed to get fork: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("Expected status Bad Request for %q, got %d", stateID, resp.StatusCode)
		}
	}

	for _, stateID := range []string{"head", "finalized", "12800", "0x" + strings.Repeat("ab", 32)} {
		resp, err := http.Get(base + stateID)
		if err != nil {
			t.Fatalf("Failed to get fork: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Expected status OK for %q, got %d", stateID, resp.StatusCode)
		}
		var fork beacon.ForkResponse
		err = json.NewDecoder(resp.Body).Decode(&fork)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("Failed to decode fork: %v", err)
		}
		if fork.Data == nil || *fork.Data != *testMockBeacon.MockFork {
			t.Fatalf("Unexpected fork data: %+v", fork.Data)
		}
		if fork.ExecutionOptimistic != testMockBeacon.MockForkOptimistic {
			t.Fatalf("Expected execution_optimistic %v, got %v", testMockBeacon.MockForkOptimistic, fork.ExecutionOptimistic)
		}
	}
}

func TestForkHandlerErrors(t *testing.T) {
	mock := &test.MockBeacon{}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   mock,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	url := "http://" + svc.Listener.Addr().String() + "/api/v1/fork/head"

	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"upstream 404", fmt.Errorf("wrapped: %w", &api.Error{StatusCode: http.StatusNotFound}), http.StatusNotFound},
		{"upstream 500", &api.Error{StatusCode: http.StatusInternalServerError}, http.StatusInternalServerError},
		{"generic error", errors.New("client is not active"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock.MockForkErr = tc.err
			resp, err := http.Get(url)
			if err != nil {
				t.Fatalf("Failed to get fork: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("Expected status %d, got %d", tc.status, resp.StatusCode)
			}
			var body map[string]string
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("Failed to decode error body: %v", err)
			}
			if body["error"] == "" {
				t.Fatalf("Expected error message in body, got %v", body)
			}
		})
	}
}

func TestChainHandlers(t *testing.T) {
	mock := &test.MockBeacon{
		MockGenesis: &apiv1.Genesis{
			GenesisTime:           time.Unix(1797534600, 0),
			GenesisValidatorsRoot: phase0.Root{0xab},
			GenesisForkVersion:    phase0.Version{0x10, 0x00, 0x10, 0x1b},
		},
		MockDepositContract: &apiv1.DepositContract{
			ChainID: 39438167,
			Address: common.HexToAddress("0x00000000219ab540356cBB839Cbe05303d7705Fa").Bytes(),
		},
	}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   mock,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/api/v1/genesis", `{"data":{"genesis_time":"1797534600","genesis_validators_root":"0xab` + strings.Repeat("00", 31) + `","genesis_fork_version":"0x1000101b"}}`},
		{"/api/v1/deposit_contract", `{"data":{"chain_id":"39438167","address":"0x00000000219ab540356cbb839cbe05303d7705fa"}}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			url := "http://" + svc.Listener.Addr().String() + tc.path

			mock.MockChainErr = nil
			resp, err := http.Get(url)
			if err != nil {
				t.Fatalf("Failed to get %s: %v", tc.path, err)
			}
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("Expected status OK, got %d", resp.StatusCode)
			}
			assertOpenAPIResponse(t, http.MethodGet, tc.path, resp.StatusCode, body)
			if got := strings.TrimSpace(string(body)); got != tc.want {
				t.Fatalf("Expected %s, got %s", tc.want, got)
			}

			mock.MockChainErr = errors.New("cache not initialized")
			resp, err = http.Get(url)
			if err != nil {
				t.Fatalf("Failed to get %s: %v", tc.path, err)
			}
			readBody(t, resp)
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("Expected status Internal Server Error, got %d", resp.StatusCode)
			}
		})
	}
}

func TestHealth(t *testing.T) {
	mock := &test.MockBeacon{}
	svc := Service{
		Context:  t.Context(),
		Logger:   newTestLogger(t),
		Beacon:   mock,
		Listener: httptest.NewUnstartedServer(nil).Listener,
		Port:     0,
	}

	go func() {
		if err := svc.Run(); err != nil {
			panic(err)
		}
	}()

	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"healthy", nil, http.StatusOK},
		{"unhealthy", errors.New("cache is stale"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock.MockHealthErr = tc.err
			resp, err := http.Get("http://" + svc.Listener.Addr().String() + "/health")
			if err != nil {
				t.Fatalf("Failed to get health: %v", err)
			}
			readBody(t, resp)
			if resp.StatusCode != tc.status {
				t.Fatalf("Expected status %d, got %d", tc.status, resp.StatusCode)
			}
		})
	}
}
