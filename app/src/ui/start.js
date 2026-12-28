
// Everything above only defines things. Start once all parts exist.
clear();Language.start();paintLanguage();list();testLocalML();
if(localService)modelHealth().then(names=>{modelNames=names;paintBadge()});
