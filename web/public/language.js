(() => {
 const ui={
 en:['Check a message','Paste the offer, payment request or suspicious link','Scan message','Warning signs','What to check next','Identifiers in the message','Prepare an incident report','Print or save PDF','Remove personal details first. Scanning does not save your message or open its links.','Warning signs found','Unsure','No known flags found','Verify the sender using independently obtained contact details.','No rule matched.','Scan complete.','Checking…'],
 hi:['संदेश जाँचें','ऑफ़र, भुगतान अनुरोध या संदिग्ध लिंक यहाँ डालें','संदेश जाँचें','चेतावनी के संकेत','आगे क्या जाँचें','संदेश में मिले पहचान चिह्न','घटना रिपोर्ट तैयार करें','प्रिंट करें या PDF सहेजें','पहले निजी जानकारी हटाएँ। स्कैन करने पर संदेश सहेजा नहीं जाता और लिंक नहीं खोले जाते।','चेतावनी के संकेत मिले','पर्याप्त जानकारी नहीं','कोई ज्ञात चेतावनी संकेत नहीं मिला','स्वतंत्र रूप से प्राप्त आधिकारिक संपर्क से भेजने वाले की पहचान जाँचें।','कोई नियम मेल नहीं खाया।','जाँच पूरी हुई।','जाँच जारी है…'],
 ml:['സന്ദേശം പരിശോധിക്കുക','ജോലി വാഗ്ദാനം, പണം ആവശ്യപ്പെടുന്ന സന്ദേശം അല്ലെങ്കിൽ സംശയമുള്ള ലിങ്ക് ഇവിടെ നൽകുക','പരിശോധിക്കുക','മുന്നറിയിപ്പ് സൂചനകൾ','അടുത്തതായി പരിശോധിക്കേണ്ടത്','സന്ദേശത്തിലെ തിരിച്ചറിയൽ വിവരങ്ങൾ','സംഭവ റിപ്പോർട്ട് തയ്യാറാക്കുക','പ്രിന്റ് ചെയ്യുക അല്ലെങ്കിൽ PDF ആയി സൂക്ഷിക്കുക','ആദ്യം വ്യക്തിഗത വിവരങ്ങൾ നീക്കുക. പരിശോധനയ്ക്കായി സന്ദേശം സൂക്ഷിക്കുകയോ ലിങ്കുകൾ തുറക്കുകയോ ചെയ്യില്ല.','മുന്നറിയിപ്പ് സൂചനകൾ കണ്ടെത്തി','തീരുമാനിക്കാൻ വിവരങ്ങൾ പോരാ','അറിയപ്പെടുന്ന മുന്നറിയിപ്പ് സൂചനകൾ കണ്ടെത്തിയില്ല','സ്വതന്ത്രമായി കണ്ടെത്തിയ ഔദ്യോഗിക നമ്പർ വഴി അയച്ചയാളുടെ വിവരങ്ങൾ പരിശോധിക്കുക.','ഒരു നിയമവും പൊരുത്തപ്പെട്ടില്ല.','പരിശോധന പൂർത്തിയായി.','പരിശോധിക്കുന്നു…']
 };
 const select=document.querySelector('#language');
 const selectors=['h1','label[for=message]','#submit','#findings strong:nth-of-type(1)','#findings strong:nth-of-type(2)','#findings details summary','#pack summary','#print','#form small'];
 function apply(){const lang=select.value;document.documentElement.lang=lang;selectors.forEach((s,i)=>document.querySelector(s).textContent=ui[lang][i]);document.querySelector('#result').hidden=true;document.querySelector('#status').textContent=''}
 select.onchange=apply;
 window.localized=(index)=>ui[select.value][index];
 window.localVerdict=value=>ui[select.value][{'Warning signs found':9,'Unsure':10,'No known flags found':11}[value]]||value;
})();
