# Traduction des erreurs de bind en diagnostic (Test-LdapBind.ps1) et préparation des comptes de test
# (New-TestScenarioAccount.ps1), sans annuaire : les fonctions sont extraites des scripts par leur arbre
# syntaxique, sans exécuter le reste (connexion LDAP, cmdlets AD).

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    function Import-ScriptPart([string]$Path, [string[]]$Functions, [string[]]$Variables = @()) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        foreach ($v in $Variables) {
            $assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $n.Left.Extent.Text -eq "`$$v" }, $true)
            . ([scriptblock]::Create($assign.Extent.Text))
            Set-Variable -Name $v -Value (Get-Variable -Name $v -ValueOnly) -Scope Script
        }
        foreach ($f in $Functions) {
            $def = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f }, $true)
            . ([scriptblock]::Create($def.Extent.Text.Replace("function $f", "function script:$f")))
        }
    }
    Import-ScriptPart (Join-Path $root 'Test-LdapBind.ps1') -Functions 'Get-AdErrorDiagnosis' -Variables 'adErrorCodes'
    Import-ScriptPart (Join-Path $root 'New-TestScenarioAccount.ps1') -Functions 'Remove-Diacritics'
}

Describe 'Codes d''erreur AD étendus (data XXX)' {
    It '<Code> : <Expected>' -ForEach @(
        @{ Code = '52e'; Expected = '*identifiants*' }
        @{ Code = '533'; Expected = '*désactivé*' }
        @{ Code = '701'; Expected = '*expiré*' }
        @{ Code = '775'; Expected = '*verrouillé*' }
        @{ Code = '773'; Expected = '*changer*' }
    ) {
        $msg = "80090308: LdapErr: DSID-0C09050F, comment: AcceptSecurityContext error, data $Code, v4563"
        $d = Get-AdErrorDiagnosis -ErrorMessage $msg
        $d.Code | Should -Be $Code
        $d.Diagnosis | Should -BeLike $Expected
    }

    It 'chaque code du catalogue a un diagnostic' {
        foreach ($k in $adErrorCodes.Keys) { (Get-AdErrorDiagnosis -ErrorMessage "data $k").Diagnosis | Should -Not -BeLike '*non catalogué*' }
    }

    It 'un code inconnu renvoie vers la référence Microsoft' {
        $d = Get-AdErrorDiagnosis -ErrorMessage 'AcceptSecurityContext error, data 9ab, v4563'
        $d.Code | Should -Be '9ab'
        $d.Diagnosis | Should -BeLike '*non catalogué*'
    }
}

Describe 'Erreurs sans code AD' {
    It 'un certificat refusé est diagnostiqué comme un problème de confiance LDAPS' {
        (Get-AdErrorDiagnosis -ErrorMessage 'The SSL certificate could not be validated').Diagnosis | Should -BeLike '*certificat LDAPS*'
    }
    It 'un serveur qui ne répond pas sur le port est diagnostiqué comme injoignable' {
        (Get-AdErrorDiagnosis -ErrorMessage "Le serveur LDAP n'est pas disponible.").Diagnosis | Should -BeLike '*injoignable*'
    }
    It 'un message inconnu renvoie vers l''erreur brute' {
        (Get-AdErrorDiagnosis -ErrorMessage 'quelque chose d''autre').Diagnosis | Should -BeLike '*erreur brute*'
    }
}

Describe 'Nom des comptes de test' {
    It 'retire les accents, garde le reste' {
        Remove-Diacritics 'Élodie Lefèvre' | Should -BeExactly 'Elodie Lefevre'
    }
}
