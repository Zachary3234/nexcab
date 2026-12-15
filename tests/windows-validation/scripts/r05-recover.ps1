# Supply the stamp and nonce saved by the producer through a trusted channel.
# Never derive them by inspecting an abandoned run.
param([string]$Root,[string]$Nonce,[string]$Stamp)
. "$PSScriptRoot\r04-owned.ps1"
try{
    if(!$Root -or !$Nonce -or !$Stamp){throw 'LEDGER_INCOMPLETE missing receipt'}
    $script:sealedLedgers["$Root.json"]=$Stamp
    $run=[pscustomobject]@{Root=$Root;Ledger="$Root.json";Nonce=$Nonce}
    $result=Clear-ReceiptRun $run
    "CLEANUP_STATE=$result root=$Root"
    if($result -notin 'cleaned','cleaned_with_retained'){exit 2}
}catch{
    "CLEANUP_STATE=refused RETAINED root=$Root reason=$_"
    exit 3
}
