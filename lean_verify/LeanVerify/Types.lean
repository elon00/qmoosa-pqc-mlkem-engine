-- Grounded in qmoosa-pqc-mlkem-engine (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mlkem_engineUnitCostWei : Nat := 100000
def qmoosa_pqc_mlkem_engineMaxCap : Nat := 10000
def qmoosa_pqc_mlkem_engineDecimals : Nat := 18
inductive QmoosaPqcMlkemEngineErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
