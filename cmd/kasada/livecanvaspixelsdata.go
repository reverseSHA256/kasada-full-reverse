package main

// Code generated from a REAL Google Chrome 155 capture; DO NOT EDIT.
//
// Pixels the program's OWN canvas draw sequence renders, replayed verbatim in
// the REAL Google Chrome application on this machine through
// -mode live-chrome-measure, and keyed by each getImageData read's dimensions.
//
// PROVENANCE, corrected. The previous table was captured in **Chrome for
// Testing 152, headless, --enable-automation** (the chrome-devtools MCP's
// browser), which is not the browser we claim to be and is three versions
// older. Comparing the two, four of the five reads agreed exactly -- canvas
// rasterisation is largely stable -- but one did not:
//
//	read     headless CfT 152     real Chrome 155
//	32x32    2 distinct           2 distinct
//	64x48    162                  162
//	44x44    103                  103
//	48x48    **58**               **2**
//	32x128   119                  119
//
// The 48x48 read is a flat fill in real Chrome and carried anti-aliased
// content in the headless capture. One wrong read out of five is still a wrong
// canvas fingerprint, and mixing captures from two browsers would be worse, so
// the whole table is regenerated from one real-Chrome run.
//
// Bytes are gzipped then base64-encoded; livecanvaspixels.go decodes them and
// refuses an unmeasured read size rather than inventing one.

var liveCanvasMeasured = map[string]string{
	"32x32": "H4sIAAAAAAAC/+zNMREAAAjEsPdvGiywwEJ61zlJaulpfD6fz+fz+Xz+pS9JL+sBALKPxucAEAAA",
	"64x48": "H4sIAAAAAAAC/+yaT0ibdxzGf0htlW5dCqFFRj0otshYrfSgcdgpWKjdJu4gW6AHD+JB2vgHFKaerJ1/QPGwgxd7WJ0IVqgW" +
		"D8LoixoJSJjJFAfqRuqik2QWqxhZ/n1GxA5pjb6Jb3zfjjzwXN/k80Dy/f6e38shCpjN+C9eZPL5cyRJOtZzc3P4/X7kam1t" +
		"jdzcXIQQqjus3G6CFy5g7e2VlYHVasXr9crOIJRXU1MTCQkJ2uQHAHw3bjD/8KGsDCwWCx6Ph0g0NTXF5cuXNcsP4DWZcN67" +
		"JysDs9nM1tZWRBlsbGxQUlKiWX4A/6NHbBoMsjKYmJjA5XIRqQYGBtDpdJrkBwiMjeHV6zE/eyYrB6fTGXEG60DxDIiXIDz7" +
		"doCwgOgF8Q0IHQghx8ry7/95780GW1eXrAwWFxcJBoMRf8yPgA4Q4dwF4gMV+AEA761b/HH/vmLz0Q78BHwHfAEUAAbg/FEZ" +
		"rIP4Uh1+AN+DB7iLi6Oej0GgF/joKMbjHABRpw4/gP/xY17dvcvk2FhE83EByD0J99vuUYcfIGi3Ezh/nl/b22XNx86tLYSS" +
		"7G9crQ7/G3lv3+bPY/aEDkkif2ICvculPH8ARKF6/AC+1la2s7KQXrx4h71LkijY9+eSxMdOp/IZ/AUiST1+gODUFEEh+KWn" +
		"5z/24QPsB52xuIgIBpXNoF4+f6T7ekS/B4OB36urkSSJijD8IX8yN0eC368cv0M+f3Z2NqurqzHLwNfZyfbVq3w7MBCWP+Sb" +
		"ViuJXq9yGdxE9g586dIlZmZmYpZBn83GyytX+KGq6sgMciwWkjweZfi/J6JzwNmzZ+nv748FPl8BAugxmbBdv87Xw8NhM/jM" +
		"bOZDJebjz0R1HqqpqYmoy5GjTwEBCMBgNuPS6+mtrAybgSLz8TeiPhMWFRXxenNTKXySD/l+7fX1vNLpaG1sPDSDE8/H15zo" +
		"XJyens78/DwxlduNz2hk99o1Zru739kX/i4ogKdPo3r09vb2ibuB5ORkBgcHiblsNvwVFQTOncN95w729nYcRiP/pKdH/cil" +
		"pSXFOhKTyYTP54t9DqFd5MkTfFVV+Fpa9rqGaBXqFZXsiUJ9dTSdlloaGhpSvCtLSUnZO8O+D2poaIhJX3jmzBna2toIBAJa" +
		"xic1NTWmvWlhYSHr6+uaZLfb7afSHev1esbHx7WGT3l5+al26JWVlXvzVguanZ1V5R4lLS2N6elptfHJyclR7S4tdJdZW1vL" +
		"7u6uKuwtLS2auFPOzMxkcnLyVNn7+vo0wX7QZWVlOByOmLOPjIyofo8ezklJSTQ3N7Ozs6M4d2gH6ejoIDExUZPsb8/KxsZG" +
		"VlZWFGFfXl4mPz9f89yHubS0lNHR0ai4FxYWMBqN7yX3Yb1jXV3d3r2/zWYLyxzaM7u7u1WdbaeZSVZWFnl5eWRkZJz6+xBx" +
		"xx133HHHHXfccf+//e8AKTRdzwAwAAA=",
	"44x44": "H4sIAAAAAAAC/+zYP2tTURyH8S8WRKx2EDqVCJk62MUE3EWLgqIYFwNOgqPIFerQbA6K6HK1Dg4OGfIeMhQ6OBgEIZBBsIgo" +
		"xoiRcuufBozlEUEkaKL3nHuScyk38GyB84F77uWcnySysrJ8xv87ALoAegRqgF6DtqDX69Fut2m1WtTrdYIgIJfL+fPuB4Ug" +
		"hjfq12w2KZVKk/WeB3VHW4d59wHzwHFgGQhWYWGBeM8wiff6v52jvMP+cxg4dBc0Mybv/XjWuF4BU8Dse9Bpx95r8a0m3kG3" +
		"AkfeU2ZWG+/vwoTeadDHCXoBXU3gXTa3JvZug45aejsevPxad4+h94id1YkX0JKh97Zn7ztD75pnL6CigfdFCrw3Dbxf7deh" +
		"WoV+P7l31cD7xX6dfrnM90IBoiiZ97mB92XC/RBF9AsFvpXL9t5PBt4nDvbvzz1Rrdp7Pxt4H6TgfVs38J5MgfexgXc31t8I" +
		"Z97Q8Pxwx7P3mKF3BrThybsFmrI4r58AbXvw3krvfeivPoD2JrxvrkzQu5i++/zIrjicPwh0DvR2TN4Vx/OSgQ5egrMR7HLl" +
		"XRrDfOeP5ubgxkMIu7C4DvMdmDb1vgKdcTEviV8+nycMQzpvOhDX+wx02eX8zK5isUilUqFWq9FoPGVzcwN1QWuge6CLoNm4" +
		"sz6yuXZWVtaO7scAqL+RDEAeAAA=",
	"48x48": "H4sIAAAAAAAC/+zDMQ0AAAgEsfNvGnR80qHVAQAAAAAAAAAAm34AD69iPgAkAAA=",
	"32x128": "H4sIAAAAAAAC/7zb56seRRvH8fuFIAiCIAiCIIIgCAqCIIKIIIiIvffeTe+d9F5JbyQhyZuQkD9xHz7D87uZLHdOcmb3nBfD" +
		"3U72O3OV33XN7GYymXQvvfRS9+KLL3aTyaSMZ555pnviiSemnxd6vPLKK2UO+fzcc88tGnsymXSvvfZa9/LLL3dPP/10N5lM" +
		"uhdeeKHYYLH4b7zxRrEBpjnwxbPPPrto/DfffLN79dVXC9Pgi9oHTz311ILy33rrre71118vbFy+eP7556e/s8mTTz65YPy3" +
		"3367+ACb7/nCa9Ydvywknw8w+T75gGvd7LKQ8YjPB9iGWOADTDZglzoex/YFthEdSj5isrtY6MfjmHMIH9McxCIf4LIBv/Tj" +
		"ccycCD9+x+cDXDZgE+8Tg2PHI/8b+GwgF/gA17rNKZpo3fHLWPx33nmnDGs2B3w2CNeczCXrFgs1f6gv3n333e69994razYH" +
		"fCPxmLjANxIXY8UD9kcffVTWbA7Y9ADTiF+iz7Utwh/ij/fff7/75JNPpuuu+bj4RvQ5toguD43H8DEzko+4fGJgpz5EExOP" +
		"Q/SR7fGTh7P4/MLvRrQhedDXx/kObCN5iJ18zNr7fHmRPIhdWmMw/ORhrQfhi01Mw2cxkDyIPptLS9/4+eefF748zByiB1m7" +
		"mEx9Sn2IPtb8lrrw5ZdfFr48rOcQPbD2Wg9SH+KD1IdWHfj666/v4WekDnit9aCuD7h5TT608PlAHkYLvVpz9BCfzVMffJ/6" +
		"kNdW/nfffVf48pDd8Q1MPkg+RofSr9b1aQj/+++/LzEQPjsYmH0+bp+fflUsDuWzO7b3chC/1oPMx2vqY/SoVQN++umnaQzi" +
		"Rw/ZQqzhex9+7JIcTCwO4YuBmi8eEoPWHn7mg58crHOhpQ798ssvxQfhe+UPMVjzk4vhh5teqXXfiM8Gs/h8je378M0nGhA9" +
		"jDa28P/4448yh2gQ24uHWfzYIz1i9Cja2FIH8X///fd7+OLBe7aOHqYOZL+EKwbzOoRvzOJjRY9qfvas6VfTu7ecXVj7X3/9" +
		"NdVgvp/FTx1KfR6Lj7dq1ap7+PIBM3qYXKjzITGYehAdbul/N2/ePK0BNT96YA6z+PFJ9KiFL5bWr1/f/fzzz4Ul9mu+uMD3" +
		"d1jJB/z4pO4J5ss3b/x//vlnyqcH8fv9+HWvnhho4YuZDRs2dKtXry6s6BE2bvyS3jg1uubXNXG+fD3bxo0bu23bts3kpzbe" +
		"j2/4rZX/yCOPFPvv2bNnyjdSh1Mbozuz+KnV9TnmfIb1Hz9+vNgamybUfN9Hd9Kj9fnR4Rb+smXLuosXLxaOsXz58um+LP2Z" +
		"ddd6HL/XfLHcyr9x40bhWNuaNWum/PRH2ZssBH/FihXd9evXy1pdUy7E7g/D95vXVj79vXbtWuG7BnuIgfDNJfuSufg0oJXP" +
		"/+qQGsr+S5cuLetOf1jvTWbZfwgf78yZM92SJUuKHvCHOaUWsEufHz0wwqcBLfx169Z1J06cKHx7WPFPj8I36r3R2Hz6e+DA" +
		"gVID9HDs4TO7W3vqUcYsfjS4lb9z587u33//LTXk77//7k6dOlX4NEhcRI/7/OxPsi9p5esB/vzzz7IG/Zh4xHdtfqn56Y1y" +
		"ZjMGXw2wftez3nPnzhXb0xXff/HFF9NepObX5zZD+Mk518a7cOFC4atp4kIeZm/W50ebh/JpjpjHP336dPfrr7+WePSZTbI3" +
		"YYMwo0tj8FN7//vvv1IPceWjea1cuXLKz/60z+eroeuXa/T30KFDxe748kGNDj/1sK4HqUGtfBqEz8/0b8eOHcXm9rTskP4E" +
		"3whzTL68C3/Tpk1l/Xpq3x09enRan3/88ccps87HVj52+PxP+/nD+tVDfPUBn5/pRPg5rxmDj8cH+OLNfOi6OZ08ebLokRj3" +
		"/ccffzw6n59dG18MijtxZk7h84e8/Oabb8pvYiLnRebayhcDyXO2FwP87Nr4x44dK3agB+zv/Vh8bEPe1/zUPjY5ePBgsYd8" +
		"FA+xTX1+PQafDfD5IL2XOe3evbvM4/HHH+9+++238rsYzPk1vhrUwpdr4Rvhp/cyJ/qD64zNPLZv3z7dn0aPhvCN8MVD+HyA" +
		"v3bt2sK1XxR7e/funZ6Xs9MQvto/i5+zOd/Jhx9++KHUQzahRzmjEp9D+cZcfDZgD/mPrz/D16/4u+xRW/h6zfCtEz/1CNN3" +
		"YhAHg0/CpwfOLvhkCN8IP/Uw9cB31v/VV18VJv6uXbtK7KlP+P6ulS+W78e35vBT+/hky5YtZR7yUVywDw1aCD4tCl+uWau/" +
		"YfPw9W6tfLXeHPr81CN8v2VPiq8+ffvtt0UPfNa/jsmv62H47M0GbMIe5mO/aE5bt25t9r9YMofwaUHN912fzzf49AA/etTC" +
		"11vN4ltjzU89yBkV+8t/fPVhCJ8NcObDV59pHpssBj/1ILr06aefFt3Fp18ffvjhqHzM8A3rrvnZD7FJ8rE1/sxBnIefetzn" +
		"80H46X3wnRl89tln3WOPPdbUf9nvhM+Ws/jh9vls4m/pc8s9cP/2/PnzhW+EH+b9+DkbxpeP4qHlHpRr2W/TsPD54GH4OSPk" +
		"G3v0ljNw18GngQ/i53y2z2cD/JYzMDlkv62m6zvCN5ean3oUfl2P8MVhyx6EhunvnYHhpx8JP3EZfl5Tj8P/4IMPmmoQDbd2" +
		"PlD3ZvGNPt96a372YvPli1n5f/ny5Qfyfa750ePw9UetGnT16tXCTz+ymHz1A58W1Xysufi40UVa0MrHvXnzZnlNPyIW58tv" +
		"8X/uw9+6dWva+4iHWXwjvXjuFdbPEAzh3717d6q7R44cKXwsr3Pxc241hC+H7ty5U3TH9c6ePVuYs/jpC/r81IPW9d++fbvw" +
		"Xdd5jz3nYvGtP3w2pMd6Wqw+P3U592rDz73KFr5/H/vro5336Gn7fPaYiy8GWvlZv3og/g4fPjzlJxfwUwvk3lh813IPTu6r" +
		"4fRIPbLWB/G9D18MtPDZ8tKlS2Xd6oH7IWKwPo/Bnouf/Vkrn8/Z/NFHHy2xpx5i9fnJy7H5ztgMe0p+cA9isfiupebgO2Oi" +
		"wfzxsPyclQ1ZP72Rc86c6ZF6iNXn5/3YfGcI/J4zZ/mQswf9CGby0Wufn3v1LXy543zROaN+1PXUw5wD7t+/f0H56aX5XQ8h" +
		"njwTkPvA6rH7gDkf7vPTA7Xyc45s/X2+z+IiZzJecx4xFj/PO4gBNaTm2+PLx8RA+P6m5qcGDuFnX2Et+jF8exp6SJPvx69r" +
		"cAs/zzrlmvjyXz9kf2DttGEWP+dEQ/g5S88Zk+EeOLurB/am9ujh0yXsMflskHvu+M649+3b100mk/JMinq0kHwjPYzryDk+" +
		"d8+FNrLHXPzsiYfyE4u0UNw5Y3QvUj3EohE5jzHG5KeHZgM2N4fccxCP6b+cvy4UP8864Ig79xzYRT1I769PG5Of5z2zh8N3" +
		"Tb6mP66rHmKxhf1ZzkPG5NfPeORZNGcK1n/lypXCMkd5MSY/9/DqZ1wwc67vvfOB3GcQl34bm589rPeupf7nPmPsrz9nf3kw" +
		"Jt+6an79vIXhjFBMygd5oV/LvYCx+In/2CLnW97bk4lHeqAu0Kaa7/0Qfp1/ubef+034nglRhyaTScl/n8fm5/+B5NmKPANo" +
		"LtYr7ib/f2bSXgG3lf+/AQAffxKDAEAAAA==",
}
