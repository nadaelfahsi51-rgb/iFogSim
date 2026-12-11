# Supprime l'ancien CSV puis lance tous les scénarios (à exécuter dans C:\Users\salma\iFogSim)
Remove-Item resultats -Recurse -Force -ErrorAction SilentlyContinue
$cfg = Get-Content "$PSScriptRoot\config.json" | ConvertFrom-Json
$modes = 'base','ddos','ddos,detection','spoofing','spoofing,auth','lien','lien,secours','compromis','compromis,isolement','epuisement','epuisement,limitation','chiffrement','confiance'
foreach ($m in $modes) {
  if ($m -eq 'base') { $m = '' }
  & $cfg.java "@$($cfg.argfile)" projet.fogsec.ScenarioBase @($cfg.args) auto $m | Select-String 'Scenario :|Latence moyenne|bloques'
}
