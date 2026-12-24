var __BUNDLE_START_TIME__=Date.now();(function(g){g.__r=function(i){};g.__d=function(f,i,d){}})(this);
__d(function(g,r,i,a,m,e,d){var t=r(d[0]),o=i(d[1]);function n(s){var u=t.total(o.default.items());fetch("/api/checkout",{method:"POST",body:s});return u}o.default.addToCart({price:3}),e.checkout=n},0,[1,2]);
__d(function(g,r,i,a,m,e,d){function t(t,n){return t+n}Object.defineProperty(e,"__esModule",{value:!0}),e.total=function(n){return n.reduce(function(n,o){return t(n,o.price)},0)}},1,[]);
__d(function(g,r,i,a,m,e,d){var t=r(d[0]).save,n=[];m.exports={addToCart:function(o){return!!o&&(n.push(o),t("cart",n),!0)},items:function(){return n}}},2,[3]);
__d(function(g,r,i,a,m,e,d){e.save=function(t,n){localStorage.setItem("shop:"+t,JSON.stringify(n))}},3,[]);
__r(0);
