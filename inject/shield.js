(function(cfg){
'use strict';
var D=document,W=window,N=W.fetch,Q=Element.prototype.querySelectorAll,M=Element.prototype.matches;
var fetchFn=typeof N==='function'?N.bind(W):null;
var sheet=null;
var HIDE='{display:none!important}';
try{sheet=new CSSStyleSheet();sheet.replaceSync(cfg.css.map(function(c){return c[0]+(c[1]?'{'+c[1]+'}':HIDE);}).join('\n'));}catch(e){}
function keepSheet(){
  // Some pages assign the whole list and drop ours.
  if(!sheet)return;
  try{var a=D.adoptedStyleSheets;if(Array.prototype.indexOf.call(a,sheet)<0)D.adoptedStyleSheets=Array.prototype.slice.call(a).concat(sheet);}catch(e){}
}
keepSheet();
if(cfg.gpc)try{Object.defineProperty(Navigator.prototype,'globalPrivacyControl',{get:function(){return true;},configurable:true,enumerable:true});}catch(e){}

// ---- rules with conditions CSS cannot express
function tester(a){
  var m=/^\/(.+)\/([a-z]*)$/.exec(a);
  if(m)try{var r=new RegExp(m[1],m[2].replace('g',''));return function(s){return r.test(s);};}catch(e){}
  a=a.replace(/^(["'])([\s\S]*)\1$/,'$2');
  return function(s){return s.indexOf(a)>=0;};
}
function cssTest(pseudo){return function(arg){
  var i=arg.indexOf(':'),p=arg.slice(0,i).trim(),v=arg.slice(i+1).trim(),t=/^\/.+\/[a-z]*$/.test(v)?tester(v):function(s){return s===v;};
  return function(e){var s=W.getComputedStyle(e,pseudo);return !!s&&t(s.getPropertyValue(p)||s[p]||'');};
};}
var filters={
  'has-text':function(a){var t=tester(a);return function(e){return t(e.textContent||'');};},
  'min-text-length':function(a){return function(e){return (e.textContent||'').length>=+a;};},
  'matches-css':cssTest(null),'matches-css-before':cssTest('::before'),'matches-css-after':cssTest('::after'),
  'matches-path':function(a){var t=tester(a);return function(){return t(location.pathname+location.search);};},
  'matches-attr':function(a){
    var m=/^(\/.+?\/|"(?:[^"\\]|\\.)*"|[^=]+)(?:=([\s\S]+))?$/.exec(a)||[];
    var strip=function(s){return s.replace(/^"([\s\S]*)"$/,'$1');};
    var k=strip(m[1]||''),n=/^\/.+\/$/.test(k)?tester(k):function(s){return s===k;};
    var vs=m[2]===undefined?null:strip(m[2]),v=vs===null?function(){return true;}:/^\/.+\/[a-z]*$/.test(vs)?tester(vs):function(s){return s===vs;};
    return function(e){for(var i=0;i<e.attributes.length;i++)if(n(e.attributes[i].name)&&v(e.attributes[i].value))return true;return false;};
  }
};
function compile(rule){
  var steps=rule.selector.map(function(op,i){
    var a=op.arg;
    if(op.type==='css-selector'){
      if(i===0)return function(){return Array.prototype.slice.call(D.querySelectorAll(a));};
      if(/^\s*[>+~]|^\s/.test(a))return function(ns){
        var out=[];ns.forEach(function(e){
          var s=a.trim(),base=e,sel=':scope '+s;
          if(/^[+~]/.test(s)){base=e.parentElement;if(!base)return;sel=':scope > :nth-child('+(Array.prototype.indexOf.call(base.children,e)+1)+') '+s;}
          out.push.apply(out,Q.call(base,sel));
        });return out;};
      return function(ns){return ns.filter(function(e){return M.call(e,a);});};
    }
    if(op.type==='upward')return function(ns){return ns.map(function(e){
      if(/^\d+$/.test(a)){for(var n=+a;n>0&&e;n--)e=e.parentElement;return e;}
      return e.parentElement&&e.parentElement.closest(a);}).filter(Boolean);};
    if(op.type==='xpath')return function(ns){var out=[];(ns||[D]).forEach(function(e){
      var r=D.evaluate(a,e,null,XPathResult.UNORDERED_NODE_SNAPSHOT_TYPE,null);
      for(var i=0;i<r.snapshotLength;i++){var n=r.snapshotItem(i);if(n.nodeType===1)out.push(n);}});return out;};
    if(!filters[op.type])throw 0;
    var f=filters[op.type](a);
    return function(ns){return (ns||Array.prototype.slice.call(D.querySelectorAll('*'))).filter(f);};
  });
  var act=rule.action;
  return function(){
    var ns=null;
    for(var i=0;i<steps.length;i++){ns=steps[i](ns);if(!ns.length)return;}
    ns.forEach(function(e){
      if(!act)e.style.setProperty('display','none','important');
      else if(act.type==='remove')e.remove();
      else if(act.type==='style'){if(e.__dh!==act.arg){try{Object.defineProperty(e,'__dh',{value:act.arg,configurable:true});}catch(x){}e.style.cssText+=';'+act.arg;}}
      else if(act.type==='remove-attr')e.removeAttribute(act.arg);
      else if(act.type==='remove-class')e.classList.remove(act.arg);
    });
  };
}
var procs=[];
cfg.proc.forEach(function(p){try{procs.push(compile(p));}catch(e){}});
function runProcs(){procs.forEach(function(p){try{p();}catch(e){}});}

// ---- general rules by class and id, and the empty boxes blocked frames leave behind
var seen=new Set(),classes=[],ids=[],frames=[],frameEls=[];
function look(e){
  if(!cfg.generic)return;
  var i=e.id;
  if(i&&typeof i==='string'&&!seen.has('#'+i)){seen.add('#'+i);ids.push(i);}
  var c=e.classList;
  if(c)for(var k=0;k<c.length;k++)if(!seen.has('.'+c[k])){seen.add('.'+c[k]);classes.push(c[k]);}
}
function frame(e){var s=e.src;if(s&&/^https?:/.test(s)&&e.__dhs!==s){try{Object.defineProperty(e,'__dhs',{value:s,configurable:true});}catch(x){}frames.push([s,e.tagName==='IMG'?'image':'subdocument']);frameEls.push(e);}}
function scan(root){
  if(root.nodeType!==1)return;
  look(root);
  if(root.tagName==='IFRAME')frame(root);
  var all=Q.call(root,'[id],[class],iframe');
  for(var i=0;i<all.length;i++){look(all[i]);if(all[i].tagName==='IFRAME')frame(all[i]);}
}
function collapse(e){e.style.setProperty('display','none','important');}
function ask(){
  if(!fetchFn||!(classes.length||ids.length||frames.length))return;
  var body=JSON.stringify({c:classes.splice(0,3000),i:ids.splice(0,3000),f:frames.splice(0)}),els=frameEls.splice(0);
  fetchFn(cfg.ask,{method:'POST',body:body,credentials:'omit',cache:'no-store',keepalive:false}).then(function(r){return r.ok?r.json():null;}).then(function(r){
    if(!r)return;
    if(sheet)r.s.forEach(function(s){try{sheet.insertRule(s+HIDE,sheet.cssRules.length);}catch(e){}});
    r.b.forEach(function(i){if(els[i])collapse(els[i]);});
  }).catch(function(){});
  // A very large page has more names than one question holds.
  if(classes.length||ids.length)soon();
}
D.addEventListener('error',function(ev){var t=ev.target;if(t&&t.tagName==='IMG'){frame(t);soon();}},true);
var timer=0,slow=0;
function soon(){if(!timer)timer=setTimeout(function(){timer=0;keepSheet();ask();},40);}
function later(){if(procs.length&&!slow)slow=setTimeout(function(){slow=0;runProcs();},120);}
new MutationObserver(function(ms){
  for(var i=0;i<ms.length;i++){
    var m=ms[i];
    if(m.type==='attributes'){if(m.attributeName==='src'){if(m.target.tagName==='IFRAME')frame(m.target);}else look(m.target);}
    else for(var j=0;j<m.addedNodes.length;j++)scan(m.addedNodes[j]);
  }
  soon();later();
}).observe(D,{subtree:true,childList:true,attributes:true,attributeFilter:['class','id','src']});
if(D.documentElement)scan(D.documentElement);
soon();later();
D.addEventListener('DOMContentLoaded',function(){keepSheet();runProcs();ask();});
W.addEventListener('load',runProcs);
})
