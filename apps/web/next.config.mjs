export default {
  ...(process.env.ZT_STANDALONE==="true"?{output:"standalone"}:{}),
  poweredByHeader:false,
  images:{unoptimized:true},
  experimental:{serverActions:{bodySizeLimit:"320kb"}}
};
