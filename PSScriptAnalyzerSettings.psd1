# Réglages de PSScriptAnalyzer pour ce dépôt, appliqués par tests\Quality.Tests.ps1 (et par
# l'extension PowerShell de VS Code). Toute autre règle doit être respectée : zéro avertissement.
@{
    ExcludeRules = @(
        # Scripts lancés en console par une personne : l'affichage coloré est voulu, pas un flux de données.
        'PSAvoidUsingWriteHost'
        # Fonction interne : Remove-Diacritics transforme une chaîne sans rien modifier sur le système.
        'PSUseSingularNouns'
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
