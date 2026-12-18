# IPX-S-SGE: atualizações

Canal público de atualizações do IPX-S-SGE (Inpex). Cada release traz o pacote `.ipxu`, o `atualizacao.json` e o instalador completo, todos assinados com a chave de atualização da Inpex. O servidor confere a assinatura antes de aplicar qualquer pacote.

Publicação: um ramo `publicar-vX.Y.Z` com a pasta `publicar/` dispara `.github/workflows/publicar.yml`, que assina com a chave de produção guardada nos segredos do repositório (quando o pacote não chega assinado), confere a assinatura com a chave pública de produção e só então cria a release.
