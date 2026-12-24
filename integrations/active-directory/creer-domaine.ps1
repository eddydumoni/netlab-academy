# NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
<#
.SYNOPSIS
  Recrée les OU, les groupes et les comptes du module Active Directory sur un domaine de test.
.DESCRIPTION
  À lancer sur un contrôleur de domaine de lab, jamais en production. Le mot de passe initial est
  demandé à l'écran et n'est écrit nulle part. Le script peut être relancé : il ne recrée pas l'existant.
  Essai à blanc : .\creer-domaine.ps1 -WhatIf
#>
#Requires -Modules ActiveDirectory
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
$racine = (Get-ADDomain).DistinguishedName
$motDePasse = Read-Host -AsSecureString 'Mot de passe initial des comptes'

function Get-CheminOU([string]$chemin) {
    $parties = $chemin.Split('/'); [array]::Reverse($parties)
    return (($parties | ForEach-Object { "OU=$_" }) -join ',') + ",$racine"
}

$ous = 'Siege', 'Siege/Utilisateurs', 'Siege/Utilisateurs/Compta', 'Siege/Utilisateurs/RH', 'Siege/Utilisateurs/IT',
       'Siege/Postes', 'Siege/Serveurs', 'Agence', 'Agence/Utilisateurs', 'Groupes'
foreach ($ou in $ous) {
    $dn = Get-CheminOU $ou
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'")) {
        $parent = if ($ou.Contains('/')) { Get-CheminOU ($ou.Substring(0, $ou.LastIndexOf('/'))) } else { $racine }
        New-ADOrganizationalUnit -Name $ou.Split('/')[-1] -Path $parent
    }
}

$groupes = [ordered]@{ GG_Compta = 'Global'; GG_RH = 'Global'; GG_IT = 'Global'; GG_Commerce = 'Global'
    DL_Compta_M = 'DomainLocal'; DL_Compta_L = 'DomainLocal'; DL_RH_M = 'DomainLocal'; DL_IT_CT = 'DomainLocal' }
foreach ($g in $groupes.GetEnumerator()) {
    if (-not (Get-ADGroup -Filter "Name -eq '$($g.Key)'")) {
        New-ADGroup -Name $g.Key -GroupScope $g.Value -GroupCategory Security -Path (Get-CheminOU 'Groupes')
    }
}

$comptes = @(
    @{ Sam = 'a.martin'; Nom = 'Alice Martin'; OU = 'Siege/Utilisateurs/Compta'; Groupe = 'GG_Compta' }
    @{ Sam = 'b.petit'; Nom = 'Bruno Petit'; OU = 'Siege/Utilisateurs/Compta'; Groupe = 'GG_Compta' }
    @{ Sam = 'c.roux'; Nom = 'Chloé Roux'; OU = 'Siege/Utilisateurs/RH'; Groupe = 'GG_RH' }
    @{ Sam = 'd.leroy'; Nom = 'David Leroy'; OU = 'Siege/Utilisateurs/IT'; Groupe = 'GG_IT' }
    @{ Sam = 'e.faure'; Nom = 'Emma Faure'; OU = 'Agence/Utilisateurs'; Groupe = 'GG_Commerce' }
)
foreach ($c in $comptes) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$($c.Sam)'")) {
        New-ADUser -Name $c.Nom -SamAccountName $c.Sam -UserPrincipalName "$($c.Sam)@$((Get-ADDomain).DNSRoot)" `
            -Path (Get-CheminOU $c.OU) -AccountPassword $motDePasse -ChangePasswordAtLogon $true -Enabled $true
    }
    if (-not $WhatIfPreference) { Add-ADGroupMember -Identity $c.Groupe -Members $c.Sam }
}

# AGDLP : les groupes globaux entrent dans les groupes locaux qui portent les permissions.
if (-not $WhatIfPreference) {
    Add-ADGroupMember DL_Compta_M GG_Compta
    Add-ADGroupMember DL_Compta_L GG_RH
    Add-ADGroupMember DL_RH_M GG_RH
    Add-ADGroupMember DL_IT_CT GG_IT
}
